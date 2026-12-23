"""Modal dialogs for PassVolt (plain native ttk widgets)."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from src.vault import CredentialEntry, PasswordOptions, generate_password


def _center_dialog(dialog: tk.Toplevel, parent: tk.Misc) -> None:
    dialog.update_idletasks()
    pw = parent.winfo_width()
    ph = parent.winfo_height()
    px = parent.winfo_rootx()
    py = parent.winfo_rooty()
    dw = dialog.winfo_reqwidth()
    dh = dialog.winfo_reqheight()
    x = max(0, px + (pw - dw) // 2)
    y = max(0, py + (ph - dh) // 2)
    dialog.geometry(f"+{x}+{y}")


class CreateVaultDialog(tk.Toplevel):
    """Dialog to create a new encrypted vault file."""

    def __init__(self, parent: tk.Misc, initial_dir: str | None = None) -> None:
        super().__init__(parent)
        self.title("Create New Vault")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.result: tuple[str, str] | None = None
        self._initial_dir = initial_dir or str(Path.cwd())

        self._path_var = tk.StringVar()
        self._pw_var = tk.StringVar()
        self._confirm_var = tk.StringVar()
        self._show_var = tk.BooleanVar(value=False)

        frame = ttk.Frame(self, padding=14)
        frame.grid(row=0, column=0, sticky="nsew")

        ttk.Label(frame, text="Vault File:").grid(row=0, column=0, sticky="w", pady=(0, 6))
        path_row = ttk.Frame(frame)
        path_row.grid(row=0, column=1, sticky="ew", pady=(0, 6))
        ttk.Entry(path_row, textvariable=self._path_var, width=34).pack(side="left", fill="x", expand=True)
        ttk.Button(path_row, text="Browse...", command=self._browse).pack(side="left", padx=(6, 0))

        ttk.Label(frame, text="Master Password:").grid(row=1, column=0, sticky="w", pady=(0, 6))
        self._pw_entry = ttk.Entry(frame, textvariable=self._pw_var, show="*", width=44)
        self._pw_entry.grid(row=1, column=1, sticky="ew", pady=(0, 6))

        ttk.Label(frame, text="Confirm Password:").grid(row=2, column=0, sticky="w", pady=(0, 6))
        self._confirm_entry = ttk.Entry(frame, textvariable=self._confirm_var, show="*", width=44)
        self._confirm_entry.grid(row=2, column=1, sticky="ew", pady=(0, 6))

        ttk.Checkbutton(
            frame,
            text="Show passwords",
            variable=self._show_var,
            command=self._toggle_show,
        ).grid(row=3, column=1, sticky="w", pady=(0, 10))

        btns = ttk.Frame(frame)
        btns.grid(row=4, column=0, columnspan=2, sticky="e")
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Create", command=self._submit).pack(side="right")

        frame.columnconfigure(1, weight=1)
        self.bind("<Return>", lambda _e: self._submit())
        self.bind("<Escape>", lambda _e: self.destroy())
        _center_dialog(self, parent)

    def _browse(self) -> None:
        chosen = filedialog.asksaveasfilename(
            parent=self,
            title="Save New Vault",
            initialdir=self._initial_dir,
            defaultextension=".vlt",
            filetypes=[("PassVolt Vault", "*.vlt"), ("All Files", "*.*")],
        )
        if chosen:
            self._path_var.set(chosen)

    def _toggle_show(self) -> None:
        mask = "" if self._show_var.get() else "*"
        self._pw_entry.configure(show=mask)
        self._confirm_entry.configure(show=mask)

    def _submit(self) -> None:
        path = self._path_var.get().strip()
        pw = self._pw_var.get()
        confirm = self._confirm_var.get()

        if not path:
            messagebox.showwarning("Missing File", "Select a destination file for the new vault.", parent=self)
            return
        if len(pw) < 8:
            messagebox.showwarning(
                "Weak Master Password",
                "Master password must be at least 8 characters long.",
                parent=self,
            )
            return
        if pw != confirm:
            messagebox.showwarning("Mismatch", "Master passwords do not match.", parent=self)
            return

        self.result = (path, pw)
        self.destroy()


class EntryDialog(tk.Toplevel):
    """Dialog to add or edit a single credential entry."""

    def __init__(self, parent: tk.Misc, entry: CredentialEntry | None = None) -> None:
        super().__init__(parent)
        self.title("Edit Credential" if entry else "Add Credential")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.result: dict[str, str] | None = None

        self._title_var = tk.StringVar(value=entry.title if entry else "")
        self._user_var = tk.StringVar(value=entry.username if entry else "")
        self._pw_var = tk.StringVar(value=entry.password if entry else "")
        self._url_var = tk.StringVar(value=entry.url if entry else "")
        self._show_var = tk.BooleanVar(value=False)

        frame = ttk.Frame(self, padding=14)
        frame.grid(row=0, column=0, sticky="nsew")

        ttk.Label(frame, text="Title:").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self._title_entry = ttk.Entry(frame, textvariable=self._title_var, width=44)
        self._title_entry.grid(row=0, column=1, sticky="ew", pady=(0, 6))

        ttk.Label(frame, text="Username:").grid(row=1, column=0, sticky="w", pady=(0, 6))
        ttk.Entry(frame, textvariable=self._user_var, width=44).grid(row=1, column=1, sticky="ew", pady=(0, 6))

        ttk.Label(frame, text="Password:").grid(row=2, column=0, sticky="w", pady=(0, 6))
        pw_row = ttk.Frame(frame)
        pw_row.grid(row=2, column=1, sticky="ew", pady=(0, 6))
        self._pw_entry = ttk.Entry(pw_row, textvariable=self._pw_var, show="*", width=32)
        self._pw_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(pw_row, text="Generate", command=self._generate_inline).pack(side="left", padx=(6, 0))

        ttk.Checkbutton(
            frame,
            text="Show password",
            variable=self._show_var,
            command=self._toggle_show,
        ).grid(row=3, column=1, sticky="w", pady=(0, 6))

        ttk.Label(frame, text="URL:").grid(row=4, column=0, sticky="w", pady=(0, 6))
        ttk.Entry(frame, textvariable=self._url_var, width=44).grid(row=4, column=1, sticky="ew", pady=(0, 6))

        ttk.Label(frame, text="Notes:").grid(row=5, column=0, sticky="nw", pady=(0, 6))
        self._notes_text = tk.Text(frame, width=44, height=4, wrap="word")
        self._notes_text.grid(row=5, column=1, sticky="ew", pady=(0, 10))
        if entry and entry.notes:
            self._notes_text.insert("1.0", entry.notes)

        btns = ttk.Frame(frame)
        btns.grid(row=6, column=0, columnspan=2, sticky="e")
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Save", command=self._submit).pack(side="right")

        frame.columnconfigure(1, weight=1)
        self.bind("<Escape>", lambda _e: self.destroy())
        self._title_entry.focus_set()
        _center_dialog(self, parent)

    def _toggle_show(self) -> None:
        self._pw_entry.configure(show="" if self._show_var.get() else "*")

    def _generate_inline(self) -> None:
        self._pw_var.set(generate_password(PasswordOptions(length=20)))

    def _submit(self) -> None:
        title = self._title_var.get().strip()
        if not title:
            messagebox.showwarning("Missing Title", "Title is required.", parent=self)
            return
        self.result = {
            "title": title,
            "username": self._user_var.get().strip(),
            "password": self._pw_var.get(),
            "url": self._url_var.get().strip(),
            "notes": self._notes_text.get("1.0", "end-1c").strip(),
        }
        self.destroy()


class PasswordGeneratorDialog(tk.Toplevel):
    """Dialog to generate random passwords using Python secrets."""

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent)
        self.title("Password Generator")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self._length_var = tk.IntVar(value=20)
        self._upper_var = tk.BooleanVar(value=True)
        self._lower_var = tk.BooleanVar(value=True)
        self._digits_var = tk.BooleanVar(value=True)
        self._symbols_var = tk.BooleanVar(value=True)
        self._no_ambig_var = tk.BooleanVar(value=False)
        self._output_var = tk.StringVar()

        frame = ttk.Frame(self, padding=14)
        frame.grid(row=0, column=0, sticky="nsew")

        len_row = ttk.Frame(frame)
        len_row.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        ttk.Label(len_row, text="Length (8-128):").pack(side="left")
        ttk.Spinbox(
            len_row,
            from_=8,
            to=128,
            textvariable=self._length_var,
            width=6,
        ).pack(side="left", padx=(8, 0))

        ttk.Checkbutton(frame, text="Uppercase (A-Z)", variable=self._upper_var).grid(row=1, column=0, sticky="w")
        ttk.Checkbutton(frame, text="Lowercase (a-z)", variable=self._lower_var).grid(row=2, column=0, sticky="w")
        ttk.Checkbutton(frame, text="Digits (0-9)", variable=self._digits_var).grid(row=3, column=0, sticky="w")
        ttk.Checkbutton(frame, text="Symbols (!@#$...)", variable=self._symbols_var).grid(row=4, column=0, sticky="w")
        ttk.Checkbutton(
            frame,
            text="Exclude ambiguous characters (I, l, 1, O, 0)",
            variable=self._no_ambig_var,
        ).grid(row=5, column=0, sticky="w", pady=(0, 10))

        ttk.Entry(frame, textvariable=self._output_var, width=42, state="readonly").grid(
            row=6, column=0, sticky="ew", pady=(0, 10)
        )

        btns = ttk.Frame(frame)
        btns.grid(row=7, column=0, sticky="e")
        ttk.Button(btns, text="Close", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Copy", command=self._copy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Regenerate", command=self._generate).pack(side="right")

        self.bind("<Escape>", lambda _e: self.destroy())
        self._generate()
        _center_dialog(self, parent)

    def _generate(self) -> None:
        try:
            opts = PasswordOptions(
                length=int(self._length_var.get()),
                use_upper=self._upper_var.get(),
                use_lower=self._lower_var.get(),
                use_digits=self._digits_var.get(),
                use_symbols=self._symbols_var.get(),
                exclude_ambiguous=self._no_ambig_var.get(),
            )
            self._output_var.set(generate_password(opts))
        except (ValueError, tk.TclError) as exc:
            messagebox.showwarning("Invalid Options", str(exc), parent=self)

    def _copy(self) -> None:
        value = self._output_var.get()
        if value:
            self.clipboard_clear()
            self.clipboard_append(value)
            self.update()


class ChangeMasterPasswordDialog(tk.Toplevel):
    """Dialog to change the vault master password via DEK re-wrapping."""

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent)
        self.title("Change Master Password")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.result: tuple[str, str] | None = None

        self._current_var = tk.StringVar()
        self._new_var = tk.StringVar()
        self._confirm_var = tk.StringVar()
        self._show_var = tk.BooleanVar(value=False)

        frame = ttk.Frame(self, padding=14)
        frame.grid(row=0, column=0, sticky="nsew")

        ttk.Label(frame, text="Current Password:").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self._cur_entry = ttk.Entry(frame, textvariable=self._current_var, show="*", width=36)
        self._cur_entry.grid(row=0, column=1, sticky="ew", pady=(0, 6))

        ttk.Label(frame, text="New Password:").grid(row=1, column=0, sticky="w", pady=(0, 6))
        self._new_entry = ttk.Entry(frame, textvariable=self._new_var, show="*", width=36)
        self._new_entry.grid(row=1, column=1, sticky="ew", pady=(0, 6))

        ttk.Label(frame, text="Confirm New Password:").grid(row=2, column=0, sticky="w", pady=(0, 6))
        self._conf_entry = ttk.Entry(frame, textvariable=self._confirm_var, show="*", width=36)
        self._conf_entry.grid(row=2, column=1, sticky="ew", pady=(0, 6))

        ttk.Checkbutton(
            frame,
            text="Show passwords",
            variable=self._show_var,
            command=self._toggle_show,
        ).grid(row=3, column=1, sticky="w", pady=(0, 10))

        btns = ttk.Frame(frame)
        btns.grid(row=4, column=0, columnspan=2, sticky="e")
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Update", command=self._submit).pack(side="right")

        frame.columnconfigure(1, weight=1)
        self.bind("<Return>", lambda _e: self._submit())
        self.bind("<Escape>", lambda _e: self.destroy())
        self._cur_entry.focus_set()
        _center_dialog(self, parent)

    def _toggle_show(self) -> None:
        mask = "" if self._show_var.get() else "*"
        self._cur_entry.configure(show=mask)
        self._new_entry.configure(show=mask)
        self._conf_entry.configure(show=mask)

    def _submit(self) -> None:
        current_pw = self._current_var.get()
        new_pw = self._new_var.get()
        confirm_pw = self._confirm_var.get()

        if not current_pw:
            messagebox.showwarning("Required", "Enter the current master password.", parent=self)
            return
        if len(new_pw) < 8:
            messagebox.showwarning(
                "Weak Master Password",
                "New master password must be at least 8 characters long.",
                parent=self,
            )
            return
        if new_pw != confirm_pw:
            messagebox.showwarning("Mismatch", "New passwords do not match.", parent=self)
            return

        self.result = (current_pw, new_pw)
        self.destroy()
