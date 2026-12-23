"""Main Tkinter/ttk application window for PassVolt."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from src.crypto import CryptoError
from src.vault import CredentialEntry, VaultManager

from .dialogs import (
    ChangeMasterPasswordDialog,
    CreateVaultDialog,
    EntryDialog,
    PasswordGeneratorDialog,
)


class PassVoltApp:
    """Plain native desktop interface for managing encrypted local vaults."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("PassVolt")
        self.root.geometry("760x500")
        self.root.minsize(640, 420)

        self.manager = VaultManager()

        self._vault_path_var = tk.StringVar()
        self._unlock_pw_var = tk.StringVar()
        self._show_unlock_pw_var = tk.BooleanVar(value=False)
        self._search_var = tk.StringVar()
        self._status_var = tk.StringVar(value="Locked")

        self._detail_title_var = tk.StringVar()
        self._detail_user_var = tk.StringVar()
        self._detail_pw_var = tk.StringVar()
        self._detail_url_var = tk.StringVar()
        self._detail_notes_var = tk.StringVar()
        self._show_detail_pw_var = tk.BooleanVar(value=False)
        self._selected_entry: CredentialEntry | None = None

        self._container = ttk.Frame(self.root)
        self._container.pack(fill="both", expand=True)

        self._build_menu()
        self._build_status_bar()
        self._show_unlock_view()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_menu(self) -> None:
        menubar = tk.Menu(self.root)

        self._file_menu = tk.Menu(menubar, tearoff=False)
        self._file_menu.add_command(label="New Vault...", command=self._create_vault)
        self._file_menu.add_command(label="Change Master Password...", command=self._change_master_password)
        self._file_menu.add_command(label="Lock Vault", command=self._lock_vault)
        self._file_menu.add_separator()
        self._file_menu.add_command(label="Exit", command=self._on_close)
        menubar.add_cascade(label="File", menu=self._file_menu)

        tools_menu = tk.Menu(menubar, tearoff=False)
        tools_menu.add_command(label="Password Generator...", command=self._open_generator)
        menubar.add_cascade(label="Tools", menu=tools_menu)

        self.root.config(menu=menubar)
        self._sync_menu_state()

    def _sync_menu_state(self) -> None:
        state = "normal" if self.manager.is_unlocked else "disabled"
        self._file_menu.entryconfig("Change Master Password...", state=state)
        self._file_menu.entryconfig("Lock Vault", state=state)

    def _build_status_bar(self) -> None:
        bar = ttk.Frame(self.root, padding=(8, 4))
        bar.pack(side="bottom", fill="x")
        ttk.Separator(self.root, orient="horizontal").pack(side="bottom", fill="x")
        ttk.Label(bar, textvariable=self._status_var, anchor="w").pack(side="left", fill="x", expand=True)

    def _clear_container(self) -> None:
        for child in self._container.winfo_children():
            child.destroy()

    # ------------------------------------------------------------------
    # Unlock View
    # ------------------------------------------------------------------

    def _show_unlock_view(self) -> None:
        self._clear_container()
        self._unlock_pw_var.set("")
        self._show_unlock_pw_var.set(False)
        self._selected_entry = None
        self._sync_menu_state()
        self._status_var.set("Locked")

        outer = ttk.Frame(self._container, padding=24)
        outer.place(relx=0.5, rely=0.45, anchor="center")

        ttk.Label(outer, text="PassVolt", font=("TkDefaultFont", 14, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 12)
        )

        ttk.Label(outer, text="Vault File:").grid(row=1, column=0, sticky="w", pady=(0, 8))
        file_row = ttk.Frame(outer)
        file_row.grid(row=1, column=1, sticky="ew", pady=(0, 8))
        ttk.Entry(file_row, textvariable=self._vault_path_var, width=38).pack(side="left", fill="x", expand=True)
        ttk.Button(file_row, text="Browse...", command=self._browse_vault).pack(side="left", padx=(6, 0))

        ttk.Label(outer, text="Master Password:").grid(row=2, column=0, sticky="w", pady=(0, 6))
        self._unlock_pw_entry = ttk.Entry(outer, textvariable=self._unlock_pw_var, show="*", width=48)
        self._unlock_pw_entry.grid(row=2, column=1, sticky="ew", pady=(0, 6))
        self._unlock_pw_entry.bind("<Return>", lambda _e: self._unlock_vault())

        ttk.Checkbutton(
            outer,
            text="Show password",
            variable=self._show_unlock_pw_var,
            command=self._toggle_unlock_pw,
        ).grid(row=3, column=1, sticky="w", pady=(0, 12))

        actions = ttk.Frame(outer)
        actions.grid(row=4, column=0, columnspan=2, sticky="e")
        ttk.Button(actions, text="Create New Vault...", command=self._create_vault).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="Unlock", command=self._unlock_vault).pack(side="left")

        outer.columnconfigure(1, weight=1)
        self._unlock_pw_entry.focus_set()

    def _toggle_unlock_pw(self) -> None:
        self._unlock_pw_entry.configure(show="" if self._show_unlock_pw_var.get() else "*")

    def _browse_vault(self) -> None:
        chosen = filedialog.askopenfilename(
            parent=self.root,
            title="Open Vault",
            filetypes=[("PassVolt Vault", "*.vlt"), ("All Files", "*.*")],
        )
        if chosen:
            self._vault_path_var.set(chosen)
            self._unlock_pw_entry.focus_set()

    def _create_vault(self) -> None:
        dialog = CreateVaultDialog(self.root)
        self.root.wait_window(dialog)
        if not dialog.result:
            return
        path, master_pw = dialog.result
        try:
            self.manager.create(path, master_pw, overwrite=True)
        except (OSError, ValueError, CryptoError) as exc:
            messagebox.showerror("Error Creating Vault", str(exc), parent=self.root)
            return
        self._vault_path_var.set(str(Path(path)))
        self._show_vault_view()

    def _unlock_vault(self) -> None:
        path = self._vault_path_var.get().strip()
        master_pw = self._unlock_pw_var.get()
        if not path:
            messagebox.showwarning("Vault Required", "Select a vault file first.", parent=self.root)
            return
        if not master_pw:
            messagebox.showwarning("Password Required", "Enter the master password.", parent=self.root)
            return
        try:
            self.manager.unlock(path, master_pw)
        except (FileNotFoundError, CryptoError, OSError) as exc:
            messagebox.showerror("Unlock Failed", str(exc), parent=self.root)
            self._unlock_pw_var.set("")
            return
        self._unlock_pw_var.set("")
        self._show_vault_view()

    # ------------------------------------------------------------------
    # Unlocked Vault View
    # ------------------------------------------------------------------

    def _show_vault_view(self) -> None:
        self._clear_container()
        self._sync_menu_state()
        self._search_var.set("")

        main = ttk.Frame(self._container, padding=10)
        main.pack(fill="both", expand=True)

        # Toolbar
        toolbar = ttk.Frame(main)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Button(toolbar, text="Add", command=self._add_entry).pack(side="left", padx=(0, 4))
        ttk.Button(toolbar, text="Edit", command=self._edit_entry).pack(side="left", padx=(0, 4))
        ttk.Button(toolbar, text="Delete", command=self._delete_entry).pack(side="left", padx=(0, 12))
        ttk.Button(toolbar, text="Copy Password", command=self._copy_password).pack(side="left", padx=(0, 4))
        ttk.Button(toolbar, text="Copy Username", command=self._copy_username).pack(side="left", padx=(0, 12))
        ttk.Button(toolbar, text="Generator", command=self._open_generator).pack(side="left", padx=(0, 4))
        ttk.Button(toolbar, text="Lock", command=self._lock_vault).pack(side="right")

        # Search bar
        search_bar = ttk.Frame(main)
        search_bar.pack(fill="x", pady=(0, 8))
        ttk.Label(search_bar, text="Search:").pack(side="left", padx=(0, 6))
        search_entry = ttk.Entry(search_bar, textvariable=self._search_var)
        search_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(search_bar, text="Clear", command=self._clear_search).pack(side="left", padx=(6, 0))
        self._search_var.trace_add("write", lambda *_args: self._refresh_table())

        # Entries table
        table_frame = ttk.Frame(main)
        table_frame.pack(fill="both", expand=True, pady=(0, 8))

        columns = ("title", "username", "url", "updated")
        self._tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        self._tree.heading("title", text="Title")
        self._tree.heading("username", text="Username")
        self._tree.heading("url", text="URL")
        self._tree.heading("updated", text="Updated (UTC)")
        self._tree.column("title", width=180)
        self._tree.column("username", width=180)
        self._tree.column("url", width=200)
        self._tree.column("updated", width=140)

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=scrollbar.set)
        self._tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self._tree.bind("<<TreeviewSelect>>", self._on_select_entry)
        self._tree.bind("<Double-1>", lambda _e: self._edit_entry())

        # Selected entry details
        detail = ttk.LabelFrame(main, text="Selected Credential", padding=8)
        detail.pack(fill="x")

        ttk.Label(detail, text="Title:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Label(detail, textvariable=self._detail_title_var).grid(row=0, column=1, sticky="w", padx=(0, 16))
        ttk.Label(detail, text="Username:").grid(row=0, column=2, sticky="w", padx=(0, 6))
        ttk.Label(detail, textvariable=self._detail_user_var).grid(row=0, column=3, sticky="w")

        ttk.Label(detail, text="Password:").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=(4, 0))
        pw_detail = ttk.Frame(detail)
        pw_detail.grid(row=1, column=1, sticky="w", pady=(4, 0))
        ttk.Label(pw_detail, textvariable=self._detail_pw_var).pack(side="left", padx=(0, 8))
        ttk.Checkbutton(
            pw_detail,
            text="Show",
            variable=self._show_detail_pw_var,
            command=self._update_detail_panel,
        ).pack(side="left")

        ttk.Label(detail, text="URL:").grid(row=1, column=2, sticky="w", padx=(0, 6), pady=(4, 0))
        ttk.Label(detail, textvariable=self._detail_url_var).grid(row=1, column=3, sticky="w", pady=(4, 0))

        ttk.Label(detail, text="Notes:").grid(row=2, column=0, sticky="w", padx=(0, 6), pady=(4, 0))
        ttk.Label(detail, textvariable=self._detail_notes_var, wraplength=580).grid(
            row=2, column=1, columnspan=3, sticky="w", pady=(4, 0)
        )

        detail.columnconfigure(1, weight=1)
        detail.columnconfigure(3, weight=1)

        self._refresh_table()

    def _clear_search(self) -> None:
        self._search_var.set("")

    def _refresh_table(self) -> None:
        if not self.manager.is_unlocked:
            return
        for item in self._tree.get_children():
            self._tree.delete(item)

        entries = self.manager.search_entries(self._search_var.get())
        for entry in entries:
            self._tree.insert(
                "",
                "end",
                iid=entry.entry_id,
                values=(entry.title, entry.username, entry.url, entry.updated_at),
            )

        self._selected_entry = None
        self._show_detail_pw_var.set(False)
        self._update_detail_panel()
        self._update_status_bar()

    def _update_status_bar(self) -> None:
        if not self.manager.is_unlocked or self.manager.vault_path is None:
            self._status_var.set("Locked")
            return
        total = len(self.manager.list_entries())
        name = self.manager.vault_path.name
        self._status_var.set(f"Vault: {name} | Revision: {self.manager.revision} | Entries: {total}")

    def _on_select_entry(self, _event: tk.Event) -> None:
        selected = self._tree.selection()
        if not selected:
            self._selected_entry = None
        else:
            try:
                self._selected_entry = self.manager.get_entry(selected[0])
            except KeyError:
                self._selected_entry = None
        self._show_detail_pw_var.set(False)
        self._update_detail_panel()

    def _update_detail_panel(self) -> None:
        entry = self._selected_entry
        if entry is None:
            self._detail_title_var.set("-")
            self._detail_user_var.set("-")
            self._detail_pw_var.set("-")
            self._detail_url_var.set("-")
            self._detail_notes_var.set("-")
            return
        self._detail_title_var.set(entry.title)
        self._detail_user_var.set(entry.username or "-")
        if self._show_detail_pw_var.get():
            self._detail_pw_var.set(entry.password)
        else:
            self._detail_pw_var.set("*" * min(12, max(6, len(entry.password))) if entry.password else "-")
        self._detail_url_var.set(entry.url or "-")
        self._detail_notes_var.set(entry.notes or "-")

    def _add_entry(self) -> None:
        dialog = EntryDialog(self.root)
        self.root.wait_window(dialog)
        if not dialog.result:
            return
        try:
            self.manager.add_entry(**dialog.result)
        except (ValueError, OSError, CryptoError) as exc:
            messagebox.showerror("Error", str(exc), parent=self.root)
            return
        self._refresh_table()

    def _edit_entry(self) -> None:
        if self._selected_entry is None:
            messagebox.showinfo("No Selection", "Select a credential to edit.", parent=self.root)
            return
        dialog = EntryDialog(self.root, entry=self._selected_entry)
        self.root.wait_window(dialog)
        if not dialog.result:
            return
        try:
            self.manager.update_entry(self._selected_entry.entry_id, **dialog.result)
        except (KeyError, ValueError, OSError, CryptoError) as exc:
            messagebox.showerror("Error", str(exc), parent=self.root)
            return
        self._refresh_table()

    def _delete_entry(self) -> None:
        if self._selected_entry is None:
            messagebox.showinfo("No Selection", "Select a credential to delete.", parent=self.root)
            return
        confirmed = messagebox.askyesno(
            "Delete Credential",
            f"Delete '{self._selected_entry.title}'?",
            parent=self.root,
        )
        if not confirmed:
            return
        try:
            self.manager.delete_entry(self._selected_entry.entry_id)
        except (KeyError, OSError, CryptoError) as exc:
            messagebox.showerror("Error", str(exc), parent=self.root)
            return
        self._refresh_table()

    def _copy_password(self) -> None:
        if self._selected_entry is None:
            messagebox.showinfo("No Selection", "Select a credential first.", parent=self.root)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self._selected_entry.password)
        self.root.update()
        self._status_var.set(f"Copied password for '{self._selected_entry.title}'.")

    def _copy_username(self) -> None:
        if self._selected_entry is None:
            messagebox.showinfo("No Selection", "Select a credential first.", parent=self.root)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self._selected_entry.username)
        self.root.update()
        self._status_var.set(f"Copied username for '{self._selected_entry.title}'.")

    def _open_generator(self) -> None:
        dialog = PasswordGeneratorDialog(self.root)
        self.root.wait_window(dialog)

    def _change_master_password(self) -> None:
        if not self.manager.is_unlocked:
            return
        dialog = ChangeMasterPasswordDialog(self.root)
        self.root.wait_window(dialog)
        if not dialog.result:
            return
        current_pw, new_pw = dialog.result
        try:
            self.manager.change_master_password(current_pw, new_pw)
        except (CryptoError, ValueError, OSError) as exc:
            messagebox.showerror("Change Master Password Failed", str(exc), parent=self.root)
            return
        self._update_status_bar()
        messagebox.showinfo("Master Password Updated", "Vault DEK was re-wrapped with the new master password.", parent=self.root)

    def _lock_vault(self) -> None:
        self.manager.lock()
        self._show_unlock_view()

    def _on_close(self) -> None:
        self.manager.lock()
        self.root.destroy()


def run_app() -> None:
    """Launch the PassVolt desktop application."""
    root = tk.Tk()
    style = ttk.Style(root)
    if "vista" in style.theme_names():
        style.theme_use("vista")
    elif "clam" in style.theme_names():
        style.theme_use("clam")
    PassVoltApp(root)
    root.mainloop()
