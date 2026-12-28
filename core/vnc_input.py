"""Wayland/VNC input backend for Natrux via local wayvnc RFB socket (127.0.0.1:5999).

Implements the same interface as core.inputs.VirtualKeyboard so Natrux can send
keystrokes, mouse clicks, pointer moves, and scroll wheel events natively to
Wayland clients (such as Sober) running inside headless Sway + wayvnc.
"""
import os
import socket
import struct
import threading
import time

try:
    from evdev import ecodes
except ImportError:  # pragma: no cover
    ecodes = None

BTN_LEFT, BTN_RIGHT = 272, 273

# Map evdev key names -> X11 keysyms (used by RFB KeyEvent)
_KEYSYM_BY_NAME = {
    "KEY_ESC": 0xFF1B,
    "KEY_1": ord("1"), "KEY_2": ord("2"), "KEY_3": ord("3"), "KEY_4": ord("4"),
    "KEY_5": ord("5"), "KEY_6": ord("6"), "KEY_7": ord("7"), "KEY_8": ord("8"),
    "KEY_9": ord("9"), "KEY_0": ord("0"),
    "KEY_MINUS": ord("-"), "KEY_EQUAL": ord("="),
    "KEY_BACKSPACE": 0xFF08, "KEY_TAB": 0xFF09,
    "KEY_Q": ord("q"), "KEY_W": ord("w"), "KEY_E": ord("e"), "KEY_R": ord("r"),
    "KEY_T": ord("t"), "KEY_Y": ord("y"), "KEY_U": ord("u"), "KEY_I": ord("i"),
    "KEY_O": ord("o"), "KEY_P": ord("p"),
    "KEY_LEFTBRACE": ord("["), "KEY_RIGHTBRACE": ord("]"),
    "KEY_ENTER": 0xFF0D, "KEY_LEFTCTRL": 0xFFE3, "KEY_RIGHTCTRL": 0xFFE4,
    "KEY_A": ord("a"), "KEY_S": ord("s"), "KEY_D": ord("d"), "KEY_F": ord("f"),
    "KEY_G": ord("g"), "KEY_H": ord("h"), "KEY_J": ord("j"), "KEY_K": ord("k"),
    "KEY_L": ord("l"),
    "KEY_SEMICOLON": ord(";"), "KEY_APOSTROPHE": ord("'"), "KEY_GRAVE": ord("`"),
    "KEY_LEFTSHIFT": 0xFFE1, "KEY_RIGHTSHIFT": 0xFFE2, "KEY_BACKSLASH": ord("\\"),
    "KEY_Z": ord("z"), "KEY_X": ord("x"), "KEY_C": ord("c"), "KEY_V": ord("v"),
    "KEY_B": ord("b"), "KEY_N": ord("n"), "KEY_M": ord("m"),
    "KEY_COMMA": ord(","), "KEY_DOT": ord("."), "KEY_SLASH": ord("/"),
    "KEY_LEFTALT": 0xFFE9, "KEY_RIGHTALT": 0xFFEA,
    "KEY_SPACE": 0x0020, "KEY_CAPSLOCK": 0xFFE5,
    "KEY_F1": 0xFFBE, "KEY_F2": 0xFFBF, "KEY_F3": 0xFFC0, "KEY_F4": 0xFFC1,
    "KEY_F5": 0xFFC2, "KEY_F6": 0xFFC3, "KEY_F7": 0xFFC4, "KEY_F8": 0xFFC5,
    "KEY_F9": 0xFFC6, "KEY_F10": 0xFFC7, "KEY_F11": 0xFFC8, "KEY_F12": 0xFFC9,
    "KEY_HOME": 0xFF50, "KEY_UP": 0xFF52, "KEY_PAGEUP": 0xFF55,
    "KEY_LEFT": 0xFF51, "KEY_RIGHT": 0xFF53,
    "KEY_END": 0xFF57, "KEY_DOWN": 0xFF54, "KEY_PAGEDOWN": 0xFF56,
    "KEY_INSERT": 0xFF63, "KEY_DELETE": 0xFFFF,
}

_EVDEV_TO_KEYSYM = {}
if ecodes is not None:
    for _name, _sym in _KEYSYM_BY_NAME.items():
        if _name in ecodes.ecodes:
            _EVDEV_TO_KEYSYM[ecodes.ecodes[_name]] = _sym


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("VNC socket closed")
        buf.extend(chunk)
    return bytes(buf)


class VncInput:
    """Virtual keyboard & mouse backed by local wayvnc RFB protocol."""

    def __init__(self, host=None, port=None):
        self.host = host or os.environ.get("NATRUX_VNC_HOST", "127.0.0.1")
        self.port = int(port or os.environ.get("NATRUX_VNC_PORT", "5999"))
        self.lock = threading.Lock()
        self.held = set()
        self.pointer = True
        self.mouse = True
        self.width = 1280
        self.height = 800
        self.x = 640
        self.y = 400
        self.buttons = 0
        self.sock = None
        self._closed = False
        self._connect()

    def _connect(self):
        sock = socket.create_connection((self.host, self.port), timeout=5)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # 1. ProtocolVersion
        _ = _recv_exact(sock, 12)
        sock.sendall(b"RFB 003.008\n")
        # 2. Security handshake (expect SecurityType 1 = None)
        n_types = _recv_exact(sock, 1)[0]
        if n_types == 0:
            raise RuntimeError("wayvnc refused connection")
        sec_types = _recv_exact(sock, n_types)
        if 1 not in sec_types:
            raise RuntimeError(f"wayvnc requires auth (types={list(sec_types)})")
        sock.sendall(b"\x01")
        sec_result = struct.unpack("!I", _recv_exact(sock, 4))[0]
        if sec_result != 0:
            raise RuntimeError(f"wayvnc security handshake failed ({sec_result})")
        # 3. ClientInit (shared=1)
        sock.sendall(b"\x01")
        # 4. ServerInit
        init_hdr = _recv_exact(sock, 24)
        w, h = struct.unpack("!HH", init_hdr[:4])
        name_len = struct.unpack("!I", init_hdr[20:24])[0]
        if name_len:
            _recv_exact(sock, name_len)
        self.width = max(w, 1)
        self.height = max(h, 1)
        self.x = self.width // 2
        self.y = self.height // 2
        sock.settimeout(None)
        self.sock = sock
        threading.Thread(target=self._drain, args=(sock,), daemon=True).start()

    def _drain(self, sock):
        try:
            while not self._closed:
                data = sock.recv(4096)
                if not data:
                    break
        except OSError:
            pass

    def _send(self, payload):
        try:
            if self.sock is None:
                self._connect()
            self.sock.sendall(payload)
        except OSError:
            try:
                if self.sock:
                    self.sock.close()
            except OSError:
                pass
            self.sock = None
            self._connect()
            self.sock.sendall(payload)

    def _send_pointer(self):
        self._send(struct.pack("!BBHH", 5, self.buttons, self.x, self.y))

    def _send_key(self, code, down):
        if code == BTN_LEFT:
            if down:
                self.buttons |= 1
            else:
                self.buttons &= ~1
            self._send_pointer()
            return
        if code == BTN_RIGHT:
            if down:
                self.buttons |= 4
            else:
                self.buttons &= ~4
            self._send_pointer()
            return
        sym = _EVDEV_TO_KEYSYM.get(int(code))
        if sym is None:
            return
        self._send(struct.pack("!BBHI", 4, 1 if down else 0, 0, sym))

    def down(self, code):
        with self.lock:
            self._send_key(code, True)
            self.held.add(code)

    def up(self, code):
        with self.lock:
            self._send_key(code, False)
            self.held.discard(code)

    def tap(self, code, hold=0.06):
        self.down(code)
        time.sleep(hold)
        self.up(code)

    def move_to(self, fx, fy):
        with self.lock:
            self.x = round(min(max(fx, 0.0), 1.0) * (self.width - 1))
            self.y = round(min(max(fy, 0.0), 1.0) * (self.height - 1))
            self._send_pointer()
        return True

    def click(self, hold=0.05):
        with self.lock:
            self.buttons |= 1
            self._send_pointer()
        time.sleep(hold)
        with self.lock:
            self.buttons &= ~1
            self._send_pointer()

    def wheel(self, notches):
        bit = 8 if notches > 0 else 16
        for _ in range(abs(int(notches))):
            with self.lock:
                self.buttons |= bit
                self._send_pointer()
                self.buttons &= ~bit
                self._send_pointer()
            time.sleep(0.03)

    def release_all(self):
        for c in list(self.held):
            self.up(c)

    def close(self):
        self._closed = True
        try:
            self.release_all()
        except Exception:
            pass
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass
