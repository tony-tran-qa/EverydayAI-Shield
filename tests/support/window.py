"""For the tests that open a real (invisible) window."""


def walk(widget):
    """Every part inside this one, at any depth."""
    for child in widget.winfo_children():
        yield child
        yield from walk(child)
