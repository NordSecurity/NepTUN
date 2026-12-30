# This script provides means to read and configure a peer's supported ciphers via the UAPI,
# allowing to create a tunnel between two NepTUN devices using AEGIS ciphers, e.g. for
# testing with neptun-cli.
#
#
# Remarks:
#
# This script only updates the existing peer (the peer must be added first).
#
# A device uses an AEGIS variant only if its CPU has hardware acceleration for it, otherwise
# it silently falls back to ChaCha20-Poly1305. Running `get` after a successful handshake
# shows the actual cipher chosen for the session (`selected_cipher`).
#
# NepTUN does not negotiate the cipher, but rather selects the optimal variant based on
# capabilities of the underlying hardware and the other peer's supported ciphers (as
# configured). It is up to the script's user to ensure that both peers are properly set.

import argparse
import base64
import socket
import sys

SHOWN = {"public_key", "supported_ciphers", "selected_cipher", "errno"}


def uapi(iface, request):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(f"/var/run/wireguard/{iface}.sock")
        s.sendall(request.encode())
        s.shutdown(socket.SHUT_WR)
        return s.makefile().read()


parser = argparse.ArgumentParser(prog="wg-cipher")
commands = parser.add_subparsers(dest="command", required=True)

get_cmd = commands.add_parser("get", help="show the ciphers of each peer")
get_cmd.add_argument("iface", metavar="IFACE")

set_cmd = commands.add_parser("set", help="set the supported ciphers of a peer")
set_cmd.add_argument("iface", metavar="IFACE")
set_cmd.add_argument("peer", metavar="PEER_PUBKEY_B64")
set_cmd.add_argument(
    "ciphers",
    metavar="CIPHERS",
    help="comma-separated list of the supported ciphers' IANA names"
)

args = parser.parse_args()

if args.command == "get":
    request = "get=1\n\n"
else:
    key = base64.b64decode(args.peer).hex()
    request = (
        "set=1\n"
        f"public_key={key}\n"
        "update_only=true\n"
        f"supported_ciphers={args.ciphers}\n\n"
    )

reply = uapi(args.iface, request).splitlines()
separated = False
for line in reply:
    name, _, value = line.partition("=")
    if name not in SHOWN:
        continue
    if name == "public_key":
        value = base64.b64encode(bytes.fromhex(value)).decode()
    if name in ("public_key", "errno") and separated:
        print()
    print(f"{name}={value}")
    separated = True

sys.exit(0 if "errno=0" in reply else 1)
