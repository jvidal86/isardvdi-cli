package main

// helpFooter: the parts of the help that aren't one command's.
const helpFooter = `
DESKTOP NAME MATCHING
    A <desktop> argument is matched as either an exact UUID, or a case-insensitive
    substring of the desktop name. "hermes" matches "hermes DAW2 server".
    If a substring matches more than one desktop, the candidates are listed and
    the command exits 1.
    status, start, stop, extend, ssh and console also take a student's desktop as
    <deployment> <student>: isardvdi start "ASIX.1" abdellah.

ENVIRONMENT
    ISARDVDI_CONFIG_DIR      Settings folder. Default: the user's config folder + /isardvdi-cli
                             (Linux: ~/.config/isardvdi-cli; Windows: %AppData%\isardvdi-cli).
    ISARDVDI_PASSWORD        Optional: auto-fills the Microsoft password for ONE login run
                             (never stored). Leave unset to type it in the browser.
    ISARDVDI_BROWSER         The browser used for the Microsoft sign-in. Default: Edge or
                             Chrome on Windows; Chrome, Chromium or Edge on Linux.
    ISARDVDI_KEYRING=0       Keep the API key and token in private files instead of the
                             system keyring (Linux: Secret Service; Windows: Credential Manager).
    ISARDVDI_START_TIMEOUT   Seconds to wait for a desktop to start (or stop). Default: 180.
    SSH_USER                 Default user for 'isardvdi ssh' (after -l and the config's SSH_USER;
                             fallback "isard").
    ISARDVDI_MEDIA_TIMEOUT   Seconds 'media add' waits for the download. Default: 3600.

EXIT STATUS
    0  Success.
    1  Any error (no match, bad credentials, server error, timeout, ...).
    75 A temporary failure (no answer, server error): worth trying again.
`
