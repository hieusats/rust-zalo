# Manage Zalo To-Do

Manage Zalo To-Do lets a user open the To-Do view from the left navigation rail or CLI `--tab todo`, inspect open and completed tasks, toggle a task's completion status, and persist the updated state in SQLite.

## Sub-features

- `todo-open-rail` switches from Chats to `Zalo To-Do — Quản lý công việc` via the left rail icon.
- `todo-open-cli` launches directly into the To-Do view with `--tab todo`.
- `todo-toggle-done` checks an open task, switches its badge from `Đang làm` to `Hoàn thành`, decrements the left-rail To-Do badge (`2 -> 1`), and persists `done=1` in SQLite.

## How to get to it (user POV)

- Click the checkmark icon (`Zalo To-Do`) on the blue left navigation rail.
- Launch with `./target/release/zalo-rust --demo --tab todo`.
- Click a task's checkbox to mark it complete or reopen it, or click `+ Tạo việc mới` to open the creation modal.

## Driving it with control-zalo-rust

Preconditions:

- Launched with `"$CTL" launch --run-id "$RUN_ID" --demo --theme light --tab chats`.
- `"$CTL" doctor --run-id "$RUN_ID"` exits `0` with `todos=3` (`todo_1` done=1, `todo_2` done=0, `todo_3` done=0).

- **Navigate to To-Do tab.** Click the To-Do icon on the left rail. Run `"$CTL" click-target --run-id "$RUN_ID" tab-todo` and `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/todo/before.png"`. The heading `Zalo To-Do — Quản lý công việc` appears with 2 open tasks (`Đang làm`) and rail badge `2`.
- **Confirm baseline DB state.** Query the `todo` table. Run `"$CTL" db --run-id "$RUN_ID" "SELECT id, title, done FROM todo ORDER BY id;"`. `todo_2` (`Đo benchmark FTS5 tiếng Việt & bộ nhớ RSS < 80MB`) has `done=0`.
- **Toggle first open task.** Click the first task card's checkbox. Run `"$CTL" click-target --run-id "$RUN_ID" todo-checkbox-1`. The task badge flips from `Đang làm` to `Hoàn thành` and the rail badge drops from `2` to `1`.
- **Proof.** Capture the updated UI and re-query SQLite. Run `"$CTL" screenshot --run-id "$RUN_ID" --out "/tmp/zalo-rust-proof-$RUN_ID/todo/after.png"` and `"$CTL" db --run-id "$RUN_ID" "SELECT id, title, done FROM todo ORDER BY id;"`. `todo_2` now has `done=1` in SQLite and is shown completed in `after.png`.

## Gotchas

- `list_todos()` orders open tasks (`done=0`) before completed tasks (`done=1`), so the top rendered card (`todo-checkbox-1`) is `todo_2`, while `todo_1` (already `done=1`) renders at the bottom.
- Toggling `todo_2` to `done=1` re-sorts the list on next reload/order; assert by `id` in SQLite rather than row index.
- The `+ Tạo việc mới` modal (`todo-new-btn`) is also reachable from the chat composer toolbar (`To-Do` icon), which opens the same `"create_todo"` dialog.
