import importlib


def test_emit_debug_trace_returns_true():
    logger_mod = importlib.import_module("logger")
    assert logger_mod.emit_debug_trace("alice") is True
