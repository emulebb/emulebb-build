eMuleBB Rust for QNAP QTS

Install the package from App Center. It stays stopped after installation and
after an update. Rebooting does not start the daemon.
App Center may ask an administrator to approve the unsigned third-party
package. Verify its published SHA-256 before granting approval.

Choose an existing service account with a nonzero UID. Use a dedicated folder
on a persistent QTS data volume outside the managed .qpkg tree. Give the
account ownership, set mode 0700 and keep the folder private in QTS. From an
administrator SSH session run the installed service script with the folder and
account as arguments:

    /etc/init.d/emulebb-rust.sh configure-data PRIVATE_DIRECTORY SERVICE_ACCOUNT

Start and stop the daemon in App Center. Fresh profiles use a generated key and
listen on 127.0.0.1:20017. Use an SSH tunnel for initial access and get the
key from emulebb-rust-settings.toml inside the selected directory. Back up the
stopped profile before updating and use the same data folder when you start
the new package.

Incoming and temporary payloads default to the private profile. To make
completed downloads available over SMB, change Incoming in the browser settings
to a separate directory and grant the service account access to that directory.
Keep the profile and temporary payload directory private.

Uninstall preserves the chosen directory and its data. The root-only data
selection under /etc/config/emulebb-rust is also preserved for reuse.
