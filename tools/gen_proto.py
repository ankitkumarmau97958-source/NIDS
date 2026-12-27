"""Regenerate the gRPC stubs for proto/fleet.proto into nids_core/fleetpb/ (needs grpcio-tools).

    python tools/gen_proto.py
"""
from __future__ import annotations

from pathlib import Path

from grpc_tools import protoc

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "nids_core" / "fleetpb"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "__init__.py").write_text('"""Generated gRPC stubs for proto/fleet.proto (tools/gen_proto.py)."""\n')
    rc = protoc.main(["protoc", f"-I{ROOT / 'proto'}", f"--python_out={OUT}", f"--grpc_python_out={OUT}",
                      str(ROOT / "proto" / "fleet.proto")])
    if rc:
        raise SystemExit(rc)
    g = OUT / "fleet_pb2_grpc.py"            # make the generated import package-relative
    g.write_text(g.read_text().replace("import fleet_pb2 as fleet__pb2",
                                       "from nids_core.fleetpb import fleet_pb2 as fleet__pb2"))
    print("generated", sorted(p.name for p in OUT.glob("*.py")))


if __name__ == "__main__":
    main()
