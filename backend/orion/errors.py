class ToolError(RuntimeError):
    """A scan step failed; the message is safe to show to the user."""


class Cancelled(Exception):
    pass
