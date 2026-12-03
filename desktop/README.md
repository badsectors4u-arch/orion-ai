# Orion desktop client

A hardened window around the Orion server's web UI. Install the Orion server first (see `../docs/INSTALL.md`),
then each analyst installs this app, enters the server address once, and signs in.

```bash
cd desktop
npm install
npm start          # run it
npm run dist       # build an installer (Windows .exe, Linux AppImage/.deb, macOS .dmg)
```

Security: no Node access in the page (context isolation + sandbox), navigation locked to the configured server,
all permission prompts denied, one self-signed certificate can be trusted on first use (you see its fingerprint).
Note: platform FaceID / Windows Hello inside Electron depends on the OS and Electron version; the authenticator app
and recovery codes always work. If FaceID is essential, open Orion in a normal browser over https.
