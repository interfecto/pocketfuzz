"""A stand-in for the `flipctl` module that FlipCTL's Python runtime carries, so an app can be
tested off the panel.

It keeps the real module's names and signatures (flipctl-slint
`apps/python-runtime/flipctl/__init__.py`, branch `dev`) for the parts the app uses, and draws
nothing: the view on show keeps what it last drew, and `press` hands a key to that view the way
the panel does.
"""

import enum

showing = None  # the view on show


class Key(enum.Enum):
    UP = "up"
    DOWN = "down"
    LEFT = "left"
    RIGHT = "right"
    OK = "ok"
    BACK = "back"
    ESCAPE = "escape"
    VIEW = "view"
    POWER = "power"
    EDIT = "edit"
    RUN = "run"
    PTT = "ptt"


def _row(kind, label="", value="", percent=0, dim=False):
    return {"kind": kind, "label": label, "value": value, "percent": percent, "dim": dim}


def pair(label, value="", dim=False):
    return _row(0, label, value, dim=dim)


def text(line, dim=False):
    return _row(3, line, dim=dim)


def heading(label, value=""):
    return _row(5, label, value)


def item(label, status="", value="", chevrons=0, first=False, last=False, dim=False, tag=""):
    return {"label": label, "tag": tag, "status": status, "chevrons": chevrons, "dim": dim,
            "value": value, "at_start": first, "at_end": last}


def theme(name, default=0):
    """A design token; off the panel there is no theme, so always the default."""
    return default


def press(key):
    """A key on the panel: the view on show gets it, and what it didn't use is the view's own.
    Returns what closing the app returned (the `on_close` result) when the key closed it."""
    view = showing
    used = view._handler(key) if view._handler else False
    closed = None
    if not used:
        if key is Key.ESCAPE:
            closed = view._on_close() if view._on_close else None
        elif key in (Key.UP, Key.DOWN):
            view._move(1 if key is Key.DOWN else -1)
    showing.redraw()
    return closed


class _View:
    def __init__(self, buttons, on_close):
        self._buttons = buttons
        self._on_close = on_close
        self._handler = None
        self.drawn = []  # the rows or items last drawn
        self.buttons = []  # the soft bar last drawn

    def on_key(self, handler):
        self._handler = handler
        return handler

    def show(self):
        global showing
        showing = self
        self.redraw()

    def redraw(self):
        if showing is self:
            self.drawn = list(self._draw())
            labels = list(self._buttons() if callable(self._buttons) else self._buttons or [])
            self.buttons = (labels + [""] * 5)[:5]

    def _move(self, step):
        pass


class Detail(_View):
    def __init__(self, rows, buttons=None, fit_gauges=False, on_close=None):
        super().__init__(buttons, on_close)
        self._draw = rows


class Menu(_View):
    def __init__(self, items, buttons=None, on_close=None):
        super().__init__(buttons, on_close)
        self._items = items
        self.selected = 0

    def _draw(self):
        items = list(self._items())
        self.selected = max(0, min(self.selected, len(items) - 1))  # as the real menu does
        return items

    def _move(self, step):
        if self.drawn:
            self.selected = (self.selected + step) % len(self.drawn)
