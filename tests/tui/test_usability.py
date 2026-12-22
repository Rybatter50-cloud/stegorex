"""Usability tests for the operator-requested TUI improvements:
file/folder browser, keyboard paste into the path prompt, and deleting a
candidate from the picker.  Skip gracefully when Textual is absent."""
import asyncio
import os

import pytest

from stegosaurus_rex.tui.app import StegorexApp, PromptScreen
from stegosaurus_rex.tui.options import TuiOptions
from stegosaurus_rex.tui.screens import (QueueScreen, FileBrowserScreen,
                                         LogScreen, SettingsScreen)


def _names(table):
    return [table.get_row(k)[1] for k in table.rows]


def test_browser_lists_entries(tmp_path):
    (tmp_path / "zz.txt").write_text("z")
    (tmp_path / "aa.txt").write_text("a")
    sub = tmp_path / "subdir"
    sub.mkdir()

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            app.open_browser(str(tmp_path))
            await pilot.pause()
            assert isinstance(app.screen, FileBrowserScreen)
            table = app.screen.query_one("#browse-table")
            names = _names(table)
            assert "subdir" in names and "aa.txt" in names and "zz.txt" in names
            # directories sort first
            assert names[0] == "subdir"
            # current path tracked on the screen
            assert app.screen.current_dir == str(tmp_path)

    asyncio.run(run())


def test_browser_select_file(tmp_path):
    (tmp_path / "only.txt").write_text("x")

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            app.open_browser(str(tmp_path))
            await pilot.pause()
            # single file row; cursor is on it; Enter selects it
            await pilot.press("enter")
            await pilot.pause()
            assert not isinstance(app.screen, FileBrowserScreen)  # popped
            assert app.candidates == [str(tmp_path / "only.txt")]

    asyncio.run(run())


def test_browser_select_folder(tmp_path):
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "inner.txt").write_text("x")

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            app.open_browser(str(tmp_path))
            await pilot.pause()
            # cursor is on the only row, which is the directory 'sub';
            # 'd' selects it as a folder target (expanded recursively)
            await pilot.press("d")
            await pilot.pause()
            assert not isinstance(app.screen, FileBrowserScreen)
            assert app.candidates == [str(sub / "inner.txt")]

    asyncio.run(run())


def test_browser_parent_dir(tmp_path):
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            app.open_browser(str(nested))
            await pilot.pause()
            assert app.screen.current_dir == str(nested)
            await pilot.press("h")
            await pilot.pause()
            assert app.screen.current_dir == str(tmp_path / "a")
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, FileBrowserScreen)
            assert app.candidates == []  # cancel added nothing

    asyncio.run(run())


def test_delete_candidate(tmp_path):
    a = tmp_path / "a.txt"; a.write_text("a")
    b = tmp_path / "b.txt"; b.write_text("b")

    async def run():
        app = StegorexApp(TuiOptions(targets=[str(a), str(b)]))
        async with app.run_test() as pilot:
            await pilot.pause()
            assert len(app.candidates) == 2
            table = app.screen.query_one("#picker-table")
            assert table.row_count == 2
            # cursor is on row 0 ('a'); 'x' removes it
            await pilot.press("x")
            await pilot.pause()
            assert app.candidates == [str(b)]
            assert table.row_count == 1
            # picker columns: [sel, size, modified, file] — file is index 3
            remaining = [table.get_row(k)[3] for k in table.rows]
            assert remaining == [str(b)]

    asyncio.run(run())


def test_paste_into_prompt():
    pytest.importorskip("textual")
    from textual import events

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("f")  # open the add-file path prompt
            await pilot.pause()
            assert isinstance(app.screen, PromptScreen)
            inp = app.screen.query_one("#prompt-input")
            assert app.focused is inp  # the Input is focused, ready for paste
            # simulate a bracketed paste from the terminal
            app.post_message(events.Paste(text="/pasted/long/path.txt"))
            await pilot.pause()
            assert inp.value == "/pasted/long/path.txt"
            # submitting the pasted path queues it as a target source
            await pilot.press("enter")
            await pilot.pause()

    asyncio.run(run())


def test_browse_key_opens_browser():
    """The 'b' binding on the picker opens the directory browser (binding
    flow, not just the open_browser method)."""
    pytest.importorskip("textual")

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("b")
            await pilot.pause()
            assert isinstance(app.screen, FileBrowserScreen)

    asyncio.run(run())


def test_jump_bindings_1_to_5():
    """'1'..'5' jump between screens (tui-plan §3 keybindings): options,
    log, picker, and a helpful hint for run/results when no jobs exist.
    Re-pressing a jump key must not stack duplicate screens."""
    pytest.importorskip("textual")

    async def run():
        app = StegorexApp(TuiOptions())
        async with app.run_test() as pilot:
            await pilot.pause()
            # '2' opens options; pressing again does not stack a duplicate
            await pilot.press("2")
            await pilot.pause()
            assert isinstance(app.screen, SettingsScreen)
            await pilot.press("2")
            await pilot.pause()
            assert isinstance(app.screen, SettingsScreen)
            # exactly one SettingsScreen on the stack (no duplicates)
            assert sum(isinstance(s, SettingsScreen)
                       for s in app.screen_stack) == 1
            # '1' returns to the picker
            await pilot.press("1")
            await pilot.pause()
            assert isinstance(app.screen, QueueScreen)
            # '5' opens the log; '1' returns
            await pilot.press("5")
            await pilot.pause()
            assert isinstance(app.screen, LogScreen)
            await pilot.press("1")
            await pilot.pause()
            assert isinstance(app.screen, QueueScreen)
            # '3' with no jobs: hint logged, still on the picker
            await pilot.press("3")
            await pilot.pause()
            assert isinstance(app.screen, QueueScreen)
            assert any("no jobs" in line for line in app.log_lines)
            # '4' outside the run view: hint logged
            await pilot.press("4")
            await pilot.pause()
            assert any("run view" in line for line in app.log_lines)

    asyncio.run(run())