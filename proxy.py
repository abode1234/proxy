import asyncio
import sys

from loguru import logger

from config import ProxyConfig, parse_secret_bytes
from protocol import CHUNK_SIZE, perform_handshake


class ProxyServer:
    def __init__(self, config: ProxyConfig):
        self.config = config
        self.secrets = [parse_secret_bytes(s) for s in config.secrets]
        self.active_connections = 0
        self._server = None

    async def start(self):
        kwargs = {"reuse_address": True}
        if sys.platform != "win32":
            kwargs["reuse_port"] = True

        self._server = await asyncio.start_server(
            self._handle_client,
            self.config.host,
            self.config.port,
            **kwargs,
        )
        logger.info(f"Proxy listening on {self.config.host}:{self.config.port}")

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ):
        if self.active_connections >= self.config.max_connections:
            client_writer.close()
            return

        self.active_connections += 1
        peer = client_writer.get_extra_info("peername")
        logger.debug(f"New connection from {peer}")

        try:
            await self._proxy_connection(client_reader, client_writer)
        except Exception as e:
            logger.debug(f"Connection {peer} closed: {e}")
        finally:
            self.active_connections -= 1
            try:
                client_writer.close()
                await client_writer.wait_closed()
            except Exception:
                pass

    async def _proxy_connection(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ):
        result = await perform_handshake(
            client_reader,
            self.secrets,
            timeout=self.config.connection_timeout,
        )
        if result is None:
            logger.warning("Handshake failed — no matching secret or invalid client")
            return

        dc_host, dc_port = self.config.dc_addresses[result.dc_id]
        logger.debug(f"Connecting to DC{result.dc_id} at {dc_host}:{dc_port}")

        try:
            dc_reader, dc_writer = await asyncio.wait_for(
                asyncio.open_connection(dc_host, dc_port),
                timeout=self.config.connection_timeout,
            )
        except (OSError, asyncio.TimeoutError) as e:
            logger.error(f"Cannot connect to DC{result.dc_id} ({dc_host}): {e}")
            return

        dc_writer.write(result.payload_to_dc)
        await dc_writer.drain()

        task_c2d = asyncio.create_task(self._forward(client_reader, dc_writer, "client→dc"))
        task_d2c = asyncio.create_task(self._forward(dc_reader, client_writer, "dc→client"))

        try:
            done, pending = await asyncio.wait(
                [task_c2d, task_d2c],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            try:
                dc_writer.close()
                await dc_writer.wait_closed()
            except Exception:
                pass

    @staticmethod
    async def _forward(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        name: str = "",
    ):
        try:
            while True:
                chunk = await reader.read(CHUNK_SIZE)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass
