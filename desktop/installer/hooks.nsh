; Before the app is removed: the system VPN it started, if any, is stopped
; and its kill switch lifted. Windows keeps the kill switch's firewall
; filters across restarts, so without this, removing cloak could leave the
; computer without internet. A cloak-vpn service (set up with the `cloak`
; command-line tool) is left alone: it's that tool's.
!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'sc.exe query cloak-vpn'
  Pop $0
  ${If} $0 != 0
    nsExec::Exec '"$INSTDIR\cloak-desktop.exe" vpn down'
    Pop $0
    ; Not an administrator: ask, as the VPN was started.
    ${If} $0 != 0
      ExecShellWait "runas" "$INSTDIR\cloak-desktop.exe" "vpn down" SW_HIDE
    ${EndIf}
  ${EndIf}
!macroend
