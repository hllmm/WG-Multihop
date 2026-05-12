# Tray Launcher Design

## Goal

Start the Multihop UI without leaving a black command prompt window open, keep the app alive in the Windows notification area when the form is closed with X, and provide a tray-menu exit path that stops the tunnels before quitting.

## Scope

- Add a no-console launcher for the existing PowerShell WinForms UI.
- Keep the current `.cmd` file as a compatibility wrapper.
- Add a `NotifyIcon` tray icon with `Goster` and `Kapat` actions.
- Change form X behavior to hide the window instead of exiting.
- Make tray `Kapat` stop tunnels without asking for confirmation, then exit the app only when the stop sequence succeeds.

## Architecture

The UI process remains `Start-Multihop-UI.ps1`. A new `Multihop-UI.vbs` launcher starts PowerShell with `-WindowStyle Hidden`, `-STA`, and elevation through `ShellExecute(..., "runas", ...)`. The `.cmd` wrapper delegates to the VBS launcher for existing shortcuts.

The UI owns the tray icon. `FormClosing` cancels user-initiated close events and hides the form unless an explicit app-exit flag is set. The existing stop workflow is parameterized so the button path can keep confirmation while the tray exit path can skip it.

## Error Handling

Tray `Kapat` attempts the same cleanup sequence as `Tunelleri Durdur`: Exit tunnel, Main tunnel, IPv6 leak block, main endpoint bypass route, and kill switch. If cleanup reports errors, the UI shows the existing error dialog and stays open/available instead of silently exiting with tunnels or firewall rules possibly still active.

## Testing

Tests check launcher behavior from source, tray lifecycle hooks in the UI script, and that the stop function supports a no-confirmation path used by tray exit. Existing core tests continue to cover tunnel naming, runtime config generation, DNS routing checks, and stop/start command success logic.
