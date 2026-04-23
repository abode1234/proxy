import argparse
import asyncio
import sys

from loguru import logger

from config import DC_ADDRESSES, ProxyConfig, generate_secret
from proxy import ProxyServer


def parse_args():
    parser = argparse.ArgumentParser(description="MTProto Proxy Server for Telegram")
    parser.add_argument("--port",       type=int, default=443,     help="Listen port (default: 443)")
    parser.add_argument("--host",       type=str, default="0.0.0.0")
    parser.add_argument("--secret",     type=str, action="append", dest="secrets",
                        help="Proxy secret (hex). Repeat for multiple secrets.")
    parser.add_argument("--gen-secret", action="store_true",        help="Generate a new secret and exit")
    parser.add_argument("--stats-port", type=int, default=8080,     help="Stats HTTP port (default: 8080)")
    parser.add_argument("--max-conn",   type=int, default=1024,     help="Max simultaneous connections")
    parser.add_argument("--no-stats",   action="store_true",        help="Disable stats endpoint")
    return parser.parse_args()


async def run_stats_server(proxy: ProxyServer, port: int):
    from aiohttp import web

    async def stats_handler(_request):
        return web.json_response({
            "active_connections": proxy.active_connections,
            "max_connections": proxy.config.max_connections,
            "status": "ok",
        })

    app = web.Application()
    app.router.add_get("/stats", stats_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", port)
    await site.start()
    logger.info(f"Stats: http://0.0.0.0:{port}/stats")


async def main():
    args = parse_args()

    if args.gen_secret:
        s = generate_secret()
        port = args.port
        print(f"\nSecret:    {s}")
        print(f"DD-Secret: dd{s}")
        print(f"\nTelegram link:")
        print(f"  tg://proxy?server=YOUR_SERVER_IP&port={port}&secret=dd{s}")
        print(f"\nUse --secret dd{s} when starting the proxy.\n")
        sys.exit(0)

    secrets = args.secrets or []
    if not secrets:
        s = generate_secret()
        logger.warning(f"No --secret provided. Auto-generated: dd{s}")
        secrets = [f"dd{s}"]

    config = ProxyConfig(
        host=args.host,
        port=args.port,
        secrets=secrets,
        max_connections=args.max_conn,
        stats_port=args.stats_port,
        enable_stats=not args.no_stats,
        dc_addresses=DC_ADDRESSES,
    )

    proxy = ProxyServer(config)
    await proxy.start()

    if config.enable_stats:
        await run_stats_server(proxy, config.stats_port)

    logger.info("Proxy running. Press Ctrl+C to stop.")
    try:
        async with proxy._server:
            await proxy._server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down.")


if __name__ == "__main__":
    asyncio.run(main())
