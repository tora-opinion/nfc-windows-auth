import importlib.util
import re
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / 'src'))


def _load_service_module(monkeypatch):
    class ServiceFramework:
        def __init__(self, _args):
            self.status_updates = []

        # Mirrors pywin32's real signature. Accepting **kwargs here once hid a
        # TypeError that made the service impossible to stop.
        def ReportServiceStatus(
            self, serviceStatus, waitHint=5000, win32ExitCode=0, svcExitCode=0
        ):
            self.status_updates.append(
                (
                    (serviceStatus,),
                    {
                        'waitHint': waitHint,
                        'win32ExitCode': win32ExitCode,
                        'svcExitCode': svcExitCode,
                    },
                )
            )

    fake_service = SimpleNamespace(
        SERVICE_AUTO_START=2,
        SERVICE_RUNNING=4,
        SERVICE_STOP_PENDING=3,
    )
    fake_service_util = SimpleNamespace(
        ServiceFramework=ServiceFramework,
        HandleCommandLine=lambda _service: None,
    )
    monkeypatch.setitem(sys.modules, 'win32service', fake_service)
    monkeypatch.setitem(sys.modules, 'win32serviceutil', fake_service_util)

    module_path = REPO_ROOT / 'src' / 'nfc_auth_service.py'
    spec = importlib.util.spec_from_file_location(
        '_nfc_auth_service_test', module_path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_stop_reports_pending_status_while_joining_reader(monkeypatch):
    module = _load_service_module(monkeypatch)
    monkeypatch.setattr(module, 'STOP_JOIN_INTERVAL_SEC', 0.01)
    monkeypatch.setattr(module, 'STOP_JOIN_TIMEOUT_SEC', 1)
    service = module.NfcAuthService([])

    class ReaderThread:
        def __init__(self):
            self.joins_remaining = 2
            self.timeouts = []

        def is_alive(self):
            return self.joins_remaining > 0

        def join(self, timeout=None):
            self.timeouts.append(timeout)
            self.joins_remaining -= 1

    reader_thread = ReaderThread()
    service.reader_thread = reader_thread

    service.SvcStop()

    assert service.stop_event.is_set()
    assert reader_thread.timeouts == [0.01, 0.01]
    reports = service.status_updates
    assert [args[0] for args, _kwargs in reports] == [
        module.win32service.SERVICE_STOP_PENDING,
        module.win32service.SERVICE_STOP_PENDING,
    ]
    # pywin32 owns the checkpoint counter; the service must not pass one.
    assert all('checkPoint' not in kwargs for _args, kwargs in reports)
    assert all(kwargs['waitHint'] == module.STOP_WAIT_HINT_MS for _args, kwargs in reports)


def test_stop_only_uses_arguments_pywin32_accepts():
    """Pin the call shape against the real pywin32, not against the double.

    SvcStop once passed checkPoint=, which ReportServiceStatus does not take,
    so every stop request raised TypeError before stop_event was set and the
    service could not be stopped at all.
    """
    import inspect

    win32serviceutil = pytest.importorskip('win32serviceutil')
    accepted = set(
        inspect.signature(
            win32serviceutil.ServiceFramework.ReportServiceStatus
        ).parameters
    ) - {'self'}

    source = (REPO_ROOT / 'src' / 'nfc_auth_service.py').read_text(encoding='utf-8')
    used = set(re.findall(r'ReportServiceStatus\(([^)]*)\)', source, re.S))
    passed = {
        match.strip()
        for block in used
        for match in re.findall(r'(\w+)\s*=', block)
    }
    assert passed <= accepted, f'not accepted by pywin32: {sorted(passed - accepted)}'


def test_reader_loop_checks_stop_after_each_reader_call(monkeypatch, tmp_path):
    module = _load_service_module(monkeypatch)
    calls = []

    class Logger:
        def info(self, *_args):
            pass

        def warning(self, *_args):
            pass

        def error(self, *_args):
            pass

        def exception(self, *_args):
            pass

    class PipeServer:
        def __init__(self, *_args, **_kwargs):
            pass

        def start(self):
            pass

        def stop(self):
            pass

        def join(self, timeout=None):
            pass

        def is_alive(self):
            return False

    service = module.NfcAuthService([])

    class Reader:
        def __init__(self, _path):
            self.dev = None

        def open(self):
            calls.append('open')
            service.stop_event.set()

        def start_session(self):
            calls.append('start_session')

        def poll_express_card(self, timeout_ms):
            calls.append(('poll', timeout_ms))

        def close(self):
            calls.append('close')

    monkeypatch.setattr(module, 'ensure_data_dir', lambda: tmp_path)
    monkeypatch.setattr(module, 'setup_logging', lambda *_args: Logger())
    monkeypatch.setattr(module, 'load_key', lambda: b'k' * 32)
    monkeypatch.setattr(
        module,
        'load_settings',
        lambda: {'tap_ttl_sec': 30, 'poll_interval_ms': 0},
    )
    monkeypatch.setattr(module, 'load_cards', lambda: {'registered': {}})
    monkeypatch.setattr(module, 'find_libusb', lambda *_args: 'fake-libusb')
    monkeypatch.setattr(module, 'PipeServer', PipeServer)
    monkeypatch.setattr(module, 'RCS300', Reader)

    service.run_service()

    assert calls == ['open', 'close']


def test_reader_reconnect_closes_and_resets_session_with_capped_backoff(
    monkeypatch, tmp_path
):
    module = _load_service_module(monkeypatch)
    calls = []

    class Logger:
        def info(self, *_args):
            pass

        def warning(self, *_args):
            pass

        def error(self, *_args):
            pass

        def exception(self, *_args):
            pass

    class PipeServer:
        def __init__(self, *_args, **_kwargs):
            pass

        def start(self):
            pass

        def stop(self):
            pass

        def join(self, timeout=None):
            pass

        def is_alive(self):
            return False

    service = module.NfcAuthService([])
    service.stop_event.wait = lambda delay: calls.append(('wait', delay)) or False

    class Reader:
        def __init__(self, _path):
            self.dev = None
            self.opens = 0

        def open(self):
            self.opens += 1
            calls.append(('open', self.opens))
            self.dev = object()
            if self.opens == 7:
                service.stop_event.set()

        def start_session(self):
            calls.append(('start_session', self.opens))

        def poll_express_card(self, timeout_ms):
            calls.append(('poll', self.opens, timeout_ms))
            raise module.ReaderError('temporary transceive failure')

        def end_session(self):
            calls.append(('end_session', self.opens))

        def close(self):
            calls.append(('close', self.opens))
            self.dev = None

    monkeypatch.setattr(module, 'ensure_data_dir', lambda: tmp_path)
    monkeypatch.setattr(module, 'setup_logging', lambda *_args: Logger())
    monkeypatch.setattr(module, 'load_key', lambda: b'k' * 32)
    monkeypatch.setattr(
        module,
        'load_settings',
        lambda: {'tap_ttl_sec': 30, 'poll_interval_ms': 0},
    )
    monkeypatch.setattr(module, 'load_cards', lambda: {'registered': {}})
    monkeypatch.setattr(module, 'find_libusb', lambda *_args: 'fake-libusb')
    monkeypatch.setattr(module, 'PipeServer', PipeServer)
    monkeypatch.setattr(module, 'RCS300', Reader)

    service.run_service()

    waits = [call[1] for call in calls if call[0] == 'wait']
    assert waits == [1, 2, 4, 8, 16, 30]
    for attempt in range(1, 7):
        error_index = calls.index(('poll', attempt, 100))
        assert calls[error_index + 1:error_index + 4] == [
            ('end_session', attempt),
            ('close', attempt),
            ('wait', waits[attempt - 1]),
        ]
