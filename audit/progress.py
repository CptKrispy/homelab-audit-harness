"""Show that a slow step is still alive. Prints nothing when output is not a terminal."""
import sys
import threading
import time
from contextlib import contextmanager


@contextmanager
def ticking(label, stream=None):
    stream = stream or sys.stderr
    if not stream.isatty():
        yield
        return
    done, start = threading.Event(), time.monotonic()

    def tick():
        while not done.wait(1):
            stream.write(f"\r  {label}: still working, {time.monotonic() - start:.0f}s ")
            stream.flush()

    thread = threading.Thread(target=tick, daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join()
        stream.write(f"\r  {label}: took {time.monotonic() - start:.0f}s" + " " * 20 + "\n")
