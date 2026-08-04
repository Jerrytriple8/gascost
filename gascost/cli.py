"""CLI entry point for gascost."""

import argparse
import json
import sys
import os
from pathlib import Path

from .analyzer import analyze_bytecode, AnalysisResult
from .suggestions import get_suggestions
from .disassembler import disassemble


def _load_bytecode(path: str) -> str:
    """Load bytecode from .sol file (hex), .json (solc output), or raw hex file."""
    with open(path, "r") as f:
        content = f.read().strip()

    # JSON artifact (solc --combined-json or standard JSON output)
    if content.startswith("{"):
        data = json.loads(content)
        # Try various solc JSON formats
        if "bytecode" in data:
            return data["bytecode"]
        if "object" in data:
            return data["object"]
        # contracts -> <name> -> bin
        if "contracts" in data:
            for name, contract in data["contracts"].items():
                if "bin" in contract:
                    return contract["bin"]
                if "bytecode" in contract:
                    return contract["bytecode"]
        print(f"Error: Could not extract bytecode from JSON: {path}", file=sys.stderr)
        sys.exit(1)

    # Raw hex
    if content.startswith("0x") or all(c in "0123456789abcdefABCDEF" for c in content.replace("\n", "").replace(" ", "")):
        return content

    # .sol file - attempt to compile with solc
    if path.endswith(".sol"):
        print(f"Note: .sol files require compilation. Attempting solc...", file=sys.stderr)
        try:
            import subprocess
            result = subprocess.run(
                ["solc", "--bin", path],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0:
                # Parse solc --bin output (skip header lines, get hex)
                lines = result.stdout.strip().split("\n")
                hex_lines = []
                found_binary = False
                for line in lines:
                    if line.startswith("Binary of the runtime part:"):
                        found_binary = True
                        continue
                    if line.startswith("Binary:"):
                        found_binary = True
                        continue
                    if found_binary and line.strip():
                        hex_lines.append(line.strip())
                if hex_lines:
                    return "".join(hex_lines)
                # Fallback: grab first hex blob
                for line in lines:
                    stripped = line.strip()
                    if len(stripped) > 10 and all(c in "0123456789abcdefABCDEF" for c in stripped):
                        return stripped
            print(f"Error: solc compilation failed: {result.stderr}", file=sys.stderr)
        except FileNotFoundError:
            print("Error: solc not found. Provide pre-compiled bytecode hex or JSON.", file=sys.stderr)
        except Exception as e:
            print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    return content


def _render_rich(result: AnalysisResult, verbose: bool = False):
    """Render analysis result as Rich table."""
    try:
        from rich.console import Console
        from rich.table import Table
        from rich.panel import Panel
        from rich import box
    except ImportError:
        # Fallback to plain text
        _render_plain(result, verbose)
        return

    console = Console()

    # Summary panel
    console.print(Panel(
        f"[bold]Total instructions:[/] {result.total_instructions}\n"
        f"[bold]Total base gas:[/] {result.total_base_gas:,}\n"
        f"[bold]Cold storage accesses:[/] {result.cold_storage_accesses} "
        f"({result.estimated_cold_gas:,} gas)\n"
        f"[bold]Warm storage accesses:[/] {result.warm_storage_accesses} "
        f"({result.estimated_warm_gas:,} gas)\n"
        f"[bold]Function selectors found:[/] {len(result.functions)}\n"
        f"[bold]Patterns detected:[/] {len(result.patterns)}",
        title="🔍 Gas Cost Analysis",
        border_style="blue",
    ))

    # Opcode breakdown table
    table = Table(title="Opcode Breakdown", box=box.ROUNDED)
    table.add_column("Opcode", style="cyan")
    table.add_column("Count", justify="right")
    table.add_column("Base Gas", justify="right")
    table.add_column("Subtotal", justify="right", style="green")

    for stat in result.opcode_breakdown[:30]:  # Top 30
        table.add_row(stat.name, str(stat.count), str(stat.base_gas), f"{stat.subtotal:,}")

    console.print(table)

    # Function analysis
    if result.functions:
        ft = Table(title="Function Selectors", box=box.ROUNDED)
        ft.add_column("Selector", style="yellow")
        ft.add_column("Offset", justify="right")
        ft.add_column("Instructions", justify="right")
        ft.add_column("Est. Gas", justify="right", style="green")
        ft.add_column("Patterns", justify="right", style="red")

        for func in result.functions:
            ft.add_row(
                func.selector,
                str(func.offset),
                str(len(func.instructions)),
                f"{func.estimated_gas:,}",
                str(len(func.patterns)),
            )
        console.print(ft)

        if verbose:
            for func in result.functions:
                console.print(f"\n[bold yellow]Function {func.selector}[/] opcode breakdown:")
                bt = Table(box=box.SIMPLE)
                bt.add_column("Opcode")
                bt.add_column("Count", justify="right")
                bt.add_column("Subtotal", justify="right")
                for stat in func.opcode_breakdown[:15]:
                    bt.add_row(stat.name, str(stat.count), f"{stat.subtotal:,}")
                console.print(bt)

    # Patterns
    if result.patterns:
        pt = Table(title="⚠️  Detected Patterns", box=box.ROUNDED)
        pt.add_column("Severity", style="bold")
        pt.add_column("Kind")
        pt.add_column("Description")
        pt.add_column("Offset", justify="right")

        sev_colors = {"critical": "red", "high": "yellow", "medium": "cyan", "low": "dim"}
        for pat in result.patterns[:20]:
            color = sev_colors.get(pat.severity, "white")
            pt.add_row(
                f"[{color}]{pat.severity.upper()}[/]",
                pat.kind,
                pat.description,
                str(pat.location),
            )
        console.print(pt)


def _render_plain(result: AnalysisResult, verbose: bool = False):
    """Fallback plain text output."""
    print(f"Total instructions: {result.total_instructions}")
    print(f"Total base gas: {result.total_base_gas:,}")
    print(f"Cold storage: {result.cold_storage_accesses} accesses ({result.estimated_cold_gas:,} gas)")
    print(f"Warm storage: {result.warm_storage_accesses} accesses ({result.estimated_warm_gas:,} gas)")
    print(f"Function selectors: {len(result.functions)}")
    print(f"Patterns: {len(result.patterns)}")
    print()
    print("Opcode breakdown:")
    print(f"  {'Opcode':<20} {'Count':>6} {'Gas':>6} {'Subtotal':>10}")
    print(f"  {'-'*20} {'-'*6} {'-'*6} {'-'*10}")
    for stat in result.opcode_breakdown[:20]:
        print(f"  {stat.name:<20} {stat.count:>6} {stat.base_gas:>6} {stat.subtotal:>10,}")

    if result.functions:
        print(f"\nFunction selectors:")
        for func in result.functions:
            print(f"  {func.selector} @ offset {func.offset}: "
                  f"{len(func.instructions)} instrs, ~{func.estimated_gas:,} gas, "
                  f"{len(func.patterns)} patterns")

    if result.patterns:
        print(f"\nPatterns:")
        for pat in result.patterns[:10]:
            print(f"  [{pat.severity.upper()}] {pat.kind}: {pat.description} @ {pat.location}")


def _render_json(result: AnalysisResult):
    """Output as JSON."""
    data = {
        "total_instructions": result.total_instructions,
        "total_base_gas": result.total_base_gas,
        "cold_storage_accesses": result.cold_storage_accesses,
        "estimated_cold_gas": result.estimated_cold_gas,
        "warm_storage_accesses": result.warm_storage_accesses,
        "estimated_warm_gas": result.estimated_warm_gas,
        "opcode_breakdown": [
            {"name": s.name, "count": s.count, "base_gas": s.base_gas, "subtotal": s.subtotal}
            for s in result.opcode_breakdown
        ],
        "functions": [
            {
                "selector": f.selector,
                "offset": f.offset,
                "instruction_count": len(f.instructions),
                "estimated_gas": f.estimated_gas,
                "patterns": [
                    {"kind": p.kind, "severity": p.severity, "description": p.description, "location": p.location}
                    for p in f.patterns
                ],
            }
            for f in result.functions
        ],
        "patterns": [
            {"kind": p.kind, "severity": p.severity, "description": p.description,
             "location": p.location, "estimated_extra_gas": p.estimated_extra_gas}
            for p in result.patterns
        ],
    }
    print(json.dumps(data, indent=2))


def cmd_analyze(args):
    bytecode = _load_bytecode(args.file)
    result = analyze_bytecode(bytecode, selector_filter=args.selector)
    if args.json:
        _render_json(result)
    else:
        _render_rich(result, verbose=args.verbose)


def cmd_bytecode(args):
    bytecode = args.hex
    result = analyze_bytecode(bytecode, selector_filter=args.selector)
    if args.json:
        _render_json(result)
    else:
        _render_rich(result, verbose=args.verbose)


def cmd_batch(args):
    directory = Path(args.directory)
    if not directory.is_dir():
        print(f"Error: {directory} is not a directory", file=sys.stderr)
        sys.exit(1)

    files = sorted(directory.glob("*.json")) + sorted(directory.glob("*.hex")) + sorted(directory.glob("*.bin"))
    if not files:
        print(f"No bytecode files found in {directory}", file=sys.stderr)
        sys.exit(1)

    results = {}
    for f in files:
        try:
            bytecode = _load_bytecode(str(f))
            result = analyze_bytecode(bytecode)
            results[f.name] = result
        except Exception as e:
            print(f"Error processing {f.name}: {e}", file=sys.stderr)

    if args.json:
        output = {}
        for name, result in results.items():
            output[name] = {
                "total_instructions": result.total_instructions,
                "total_base_gas": result.total_base_gas,
                "patterns": len(result.patterns),
                "functions": len(result.functions),
            }
        print(json.dumps(output, indent=2))
    else:
        try:
            from rich.console import Console
            from rich.table import Table
            from rich import box
            console = Console()
            table = Table(title="Batch Analysis Results", box=box.ROUNDED)
            table.add_column("File", style="cyan")
            table.add_column("Instructions", justify="right")
            table.add_column("Base Gas", justify="right", style="green")
            table.add_column("Functions", justify="right")
            table.add_column("Patterns", justify="right", style="red")
            for name, result in results.items():
                table.add_row(name, str(result.total_instructions),
                              f"{result.total_base_gas:,}", str(len(result.functions)),
                              str(len(result.patterns)))
            console.print(table)
        except ImportError:
            print(f"{'File':<30} {'Instrs':>8} {'Gas':>10} {'Funcs':>6} {'Patterns':>8}")
            for name, result in results.items():
                print(f"{name:<30} {result.total_instructions:>8} {result.total_base_gas:>10,} "
                      f"{len(result.functions):>6} {len(result.patterns):>8}")


def cmd_suggest(args):
    bytecode = _load_bytecode(args.file)
    result = analyze_bytecode(bytecode)
    suggestions = get_suggestions(result)

    if args.json:
        output = [
            {
                "pattern_kind": s.pattern_kind,
                "severity": s.severity,
                "title": s.title,
                "description": s.description,
                "savings_estimate": s.savings_estimate,
                "code_example": s.code_example,
                "location": s.location,
            }
            for s in suggestions
        ]
        print(json.dumps(output, indent=2))
    else:
        try:
            from rich.console import Console
            from rich.panel import Panel
            from rich import box
            console = Console()
            if not suggestions:
                console.print("[green]No optimization suggestions - code looks clean![/]")
            for s in suggestions:
                color = {"critical": "red", "high": "yellow", "medium": "cyan", "low": "dim"}.get(s.severity, "white")
                console.print(Panel(
                    f"[bold]Description:[/] {s.description}\n"
                    f"[bold]Savings:[/] {s.savings_estimate}\n"
                    f"[bold]Location:[/] offset {s.location}\n\n"
                    f"[bold]Example:[/]\n{s.code_example}",
                    title=f"[{color}][{s.severity.upper()}] {s.title}[/]",
                    border_style=color,
                ))
        except ImportError:
            for s in suggestions:
                print(f"[{s.severity.upper()}] {s.title}")
                print(f"  {s.description}")
                print(f"  Savings: {s.savings_estimate}")
                print(f"  Location: offset {s.location}")
                print()


def main():
    parser = argparse.ArgumentParser(
        prog="gascost",
        description="EVM gas cost estimator from bytecode analysis",
    )
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--selector", "-s", type=str, default=None, help="Filter by function selector (0x...)")

    sub = parser.add_subparsers(dest="command")

    p_analyze = sub.add_parser("analyze", help="Analyze Solidity file or bytecode")
    p_analyze.add_argument("file", help="Path to .sol, .json, or .hex file")

    p_bytecode = sub.add_parser("bytecode", help="Analyze raw bytecode hex")
    p_bytecode.add_argument("hex", help="Bytecode hex string")

    p_batch = sub.add_parser("batch", help="Batch analyze directory")
    p_batch.add_argument("directory", help="Directory with bytecode files")

    p_suggest = sub.add_parser("suggest", help="Get optimization suggestions")
    p_suggest.add_argument("file", help="Path to .sol, .json, or .hex file")

    args = parser.parse_args()

    # Preserve json/verbose/selector from top-level for subcommands
    if not hasattr(args, 'selector') or args.selector is None:
        args.selector = getattr(args, 'selector', None)

    if args.command == "analyze":
        cmd_analyze(args)
    elif args.command == "bytecode":
        cmd_bytecode(args)
    elif args.command == "batch":
        cmd_batch(args)
    elif args.command == "suggest":
        cmd_suggest(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
