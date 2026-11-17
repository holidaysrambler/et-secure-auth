; SecureAuth NSIS hooks — per-machine install + Windows service registration.
;
; The installer runs elevated (perMachine + allowElevation + the
; requireAdministrator manifest), so Windows shows the UAC consent prompt once
; and the service can be registered without a second prompt.
;
; Electron-builder switches NSIS to the "all users" shell context for
; per-machine installs, so $APPDATA is C:\ProgramData here.

!macro customInit
  ; Upgrade path: stop an existing service before replacing its files.
  nsExec::ExecToLog '"$INSTDIR\resources\service\SecureAuthCore.exe" stop'
!macroend

!macro customInstall
  ; C:\ProgramData\SecureAuth holds the service configuration and logs.
  CreateDirectory "$APPDATA\SecureAuth"
  CreateDirectory "$APPDATA\SecureAuth\logs"

  ${IfNot} ${FileExists} "$APPDATA\SecureAuth\.env"
    FileOpen $0 "$APPDATA\SecureAuth\.env" w
    FileWrite $0 "# SecureAuth Core service configuration$\r$\n"
    FileWrite $0 "# Fill these in, then run: sc stop SecureAuthCore && sc start SecureAuthCore$\r$\n"
    FileWrite $0 "NODE_ENV=production$\r$\n"
    FileWrite $0 "HOST=127.0.0.1$\r$\n"
    FileWrite $0 "PORT=3001$\r$\n"
    FileWrite $0 "DATABASE_URL=$\r$\n"
    FileWrite $0 "OIDC_ISSUER=http://localhost:3001$\r$\n"
    FileWrite $0 "OIDC_JWKS_PRIVATE_KEY=$\r$\n"
    FileWrite $0 "SECURE_AUTH_ENCRYPTION_KEY=$\r$\n"
    FileWrite $0 "COOKIE_SECRET=$\r$\n"
    FileWrite $0 "WEBAUTHN_RP_ID=localhost$\r$\n"
    FileWrite $0 "WEBAUTHN_RP_ORIGIN=http://localhost:3001$\r$\n"
    FileWrite $0 "CORS_ALLOWED_ORIGINS=http://localhost:3001$\r$\n"
    FileClose $0
  ${EndIf}

  nsExec::ExecToLog '"$INSTDIR\resources\service\SecureAuthCore.exe" install'
  nsExec::ExecToLog '"$INSTDIR\resources\service\SecureAuthCore.exe" start'
!macroend

!macro customUnInstall
  nsExec::ExecToLog '"$INSTDIR\resources\service\SecureAuthCore.exe" stop'
  nsExec::ExecToLog '"$INSTDIR\resources\service\SecureAuthCore.exe" uninstall'
!macroend
