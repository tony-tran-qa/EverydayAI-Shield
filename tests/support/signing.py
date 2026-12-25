"""What the one window for all signatures does with a single check, for the tests: ask what waits, and sign some of it."""
import to_sign


def book_of(module):
    for name in ("_book", "_permits", "_chats"):
        if hasattr(module, name):
            one = getattr(module, name)()
            return getattr(one, "book", one)


def ask(module, config):
    return module.sign_choices(config)


def press(module, config, keys):
    """-> (was it signed, [texts])"""
    return to_sign.do(book_of(module), [(module.part, module.signed, list(keys))], config)
