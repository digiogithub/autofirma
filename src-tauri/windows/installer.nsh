; Tauri NSIS hooks: register afirma:// for the current user and run the per-user setup
; (local TLS CA trusted in the Windows store) like the original configurator.
!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\Classes\afirma" "" "URL:Afirma Protocol"
  WriteRegStr HKCU "Software\Classes\afirma" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\afirma\shell\open\command" "" '"$INSTDIR\autofirma-desktop.exe" "%1"'
  ExecWait '"$INSTDIR\autofirma-desktop.exe" --install'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ExecWait '"$INSTDIR\autofirma-desktop.exe" --uninstall'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegKey HKCU "Software\Classes\afirma"
!macroend
