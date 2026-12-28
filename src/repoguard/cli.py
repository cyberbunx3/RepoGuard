"""Command-line interface for RepoGuard."""

from __future__ import annotations

import argparse
import itertools
import sys
import threading
from contextlib import contextmanager

from repoguard.engine.model import Outcome
from repoguard.reference.sources import ECOSYSTEMS
from repoguard.report.text import clean, render
from repoguard.retrieve.policy import Cancelled, RetrievalError
from repoguard.session import inspect_url

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_CANCELLED = 130

INTRO = (
    "RepoGuard - Inspect before you trust.\n"
    "Paste a public GitHub or Hugging Face link to check it for potential security risks.\n"
)


@contextmanager
def progress(stream):
    message = "Downloading and inspecting the project. Press Ctrl-C to cancel."
    if not stream.isatty():
        print(message, file=stream, flush=True)
        yield
        return
    done = threading.Event()

    def spin() -> None:
        for frame in itertools.cycle("|/-\\"):
            stream.write(f"\r{frame} {message}")
            stream.flush()
            if done.wait(0.2):
                break

    thread = threading.Thread(target=spin, daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join()
        stream.write("\r" + " " * (len(message) + 2) + "\r")
        stream.flush()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repoguard",
        description="Inspect a public GitHub or Hugging Face project for potential security risks.",
        epilog="Exit codes: 0 completed, 1 failed or incomplete, 130 cancelled.",
    )
    commands = parser.add_subparsers(dest="command")
    inspect = commands.add_parser("inspect", help="inspect a project link")
    inspect.add_argument("url", help="public GitHub or Hugging Face link")
    commands.add_parser("serve", help="open the local browser interface")
    update = commands.add_parser("update-reference", help="download the latest security reference data")
    update.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS,
                        help="update only this ecosystem (repeatable); default is all")
    return parser


def _update_reference(ecosystems: list[str] | None) -> int:
    from repoguard.reference.sources import ReferenceDataError
    from repoguard.reference.update import update_reference

    cancel = threading.Event()
    try:
        results = update_reference(ecosystems, cancel=cancel,
                                   on_progress=lambda message: print(clean(message), flush=True))
    except (KeyboardInterrupt, Cancelled):
        cancel.set()
        print("\nUpdate cancelled. Ecosystems that had not finished kept their previous data.", file=sys.stderr)
        return EXIT_CANCELLED
    except (ReferenceDataError, RetrievalError) as exc:
        print(f"Could not update reference data: {clean(exc)} Previous data was kept.", file=sys.stderr)
        return EXIT_FAILED
    except Exception as exc:
        print(f"RepoGuard ran into an unexpected problem ({type(exc).__name__}).", file=sys.stderr)
        return EXIT_FAILED
    return EXIT_OK if all(r.ok for r in results) else EXIT_FAILED


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_FAILED
    if args.command == "serve":
        try:
            from repoguard.web.service import serve
        except ImportError:
            print("The browser interface needs FastAPI and Uvicorn to be installed.", file=sys.stderr)
            return EXIT_FAILED
        serve()
        return EXIT_OK
    if args.command == "update-reference":
        return _update_reference(args.ecosystem)
    cancel = threading.Event()
    try:
        if args.command == "inspect":
            url = args.url
        else:
            print(INTRO)
            url = input("Project link: ")
        with progress(sys.stderr):
            report = inspect_url(url, cancel=cancel)
    except (KeyboardInterrupt, Cancelled, EOFError):
        cancel.set()
        print("\nInspection cancelled.", file=sys.stderr)
        return EXIT_CANCELLED
    except RetrievalError as exc:
        print(f"Could not inspect: {clean(exc)}", file=sys.stderr)
        return EXIT_FAILED
    except Exception as exc:
        print(f"RepoGuard ran into an unexpected problem ({type(exc).__name__}).", file=sys.stderr)
        return EXIT_FAILED
    print(render(report))
    return EXIT_FAILED if report.outcome == Outcome.INCOMPLETE else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
