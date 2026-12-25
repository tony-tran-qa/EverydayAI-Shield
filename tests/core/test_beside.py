"""beside.py: work on another thread, the answer on the window's own one."""
import threading

from beside import EVERY, beside


class Root:
    """A window that calls what was asked for later, one step at a time."""

    def __init__(self):
        self.later = []

    def after(self, ms, call):
        assert ms == EVERY
        self.later.append(call)

    def run(self):
        while self.later:
            self.later.pop(0)()


def test_the_answer_comes_back_on_the_thread_of_the_window():
    root, seen, go = Root(), [], threading.Event()

    def work():
        go.wait(5)
        seen.append(("work", threading.current_thread() is threading.main_thread()))
        return 7
    beside(root, work, lambda result, problem: seen.append(("done", threading.current_thread() is threading.main_thread(), result, problem)))
    root.later.pop(0)()                                                      # looked too early: it looks again later
    assert seen == [] and len(root.later) == 1
    go.set()
    for t in threading.enumerate():
        if t is not threading.main_thread() and t.daemon:
            t.join(5)
    root.run()
    assert seen == [("work", False), ("done", True, 7, None)]


def test_an_error_is_handed_over():
    root, seen = Root(), []
    beside(root, lambda: 1 / 0, lambda result, problem: seen.append((result, type(problem).__name__)))
    while not seen:
        root.run()
    assert seen == [(None, "ZeroDivisionError")]
