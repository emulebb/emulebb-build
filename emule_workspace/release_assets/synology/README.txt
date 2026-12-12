eMuleBB Rust for Synology DSM

Install the package for your NAS CPU using Package Center manual install.
Use the package controls to start and stop the daemon. Start requires a
selected private data directory. Installation, updates
and DSM boot do not launch the daemon.

Choose an internal data volume and a directory under a private parent.
Grant the emulebb-rust system internal user access to that parent using
DSM permissions. Keep unrelated users and SMB clients out of it.
After installation, run this command over the NAS administrative SSH
session as a DSM administrator. Replace the final path with your selection.

    sudo -u emulebb-rust /var/packages/emulebb-rust/target/package-control configure-storage '/volume1/private/eMuleBB'

The package user creates the final directory if needed. It must own the
selected directory and its mode must be 0700. The package records the first
selection and checks those permissions at each Start. Keep live state out
of DSM package-managed directories.

The first Start writes a private bootstrap TOML with a random API key and
loopback WebUI. Use an SSH tunnel from your workstation to reach the WebUI
at http://127.0.0.1:20017. Read the API key from the private bootstrap TOML
through an administrative session. Keep the bootstrap file at mode 0600.

The default Incoming directory is private. To share only Incoming over
SMB, create a separate directory outside the private profile. Grant the
system internal user write access and grant your chosen SMB users the
access they need. Select that directory using the WebUI storage setting.
Do not share the profile, temporary transfer storage or bootstrap TOML.

Before an update, use Stop and back up the selected directory and
any separately selected Incoming directory. Install the new package and
use Start again. The package uses the recorded directory. Uninstalling
the package leaves the selected data directory and SMB Incoming in place.
If you later reinstall, select the same private data directory.

For a different data directory, stop and uninstall the package first.
Move the stopped profile and payloads using your normal backup or restore
procedure and reinstall. Choose the new directory before using Start.

The recipe targets DSM 7.2.2 and later with the matching native CPU.
Linux kernel requirements and DSM CA certificates still apply. The
package manifest records static package validation. Native Package Center
lifecycle and update evidence comes from matching DSM systems.
