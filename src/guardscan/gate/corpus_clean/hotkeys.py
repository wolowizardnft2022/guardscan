"""Tray helper: toggles dictation with a global hotkey."""

import socket

import keyboard


def toggle() -> None:
    with socket.create_connection(("127.0.0.1", 7788), timeout=1) as conn:
        conn.recv(16)


def main() -> None:
    keyboard.add_hotkey("ctrl+alt+d", toggle)
    keyboard.wait()


if __name__ == "__main__":
    main()
