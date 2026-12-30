#!/usr/bin/env python3
"""Phased package installation, drop-in/line-patch config injection, and UKI boot setup."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from . import configs, disk, hardware, patcher, ui

TARGET = "/mnt"
TIMEZONE = configs.DEFAULT_TIMEZONE
DEFAULT_REGDOM = configs.DEFAULT_REGDOM
DEFAULT_SHELL = configs.DEFAULT_SHELL

# Phase 1: Base OS, kernel, LUKS2, Btrfs, UKI, and recovery/audit essentials
# (CPU microcode is appended dynamically by base_packages(hw))
BASE_PACKAGES = [
    "base",
    "base-devel",
    "sudo",
    "linux",
    "linux-firmware",
    "mkinitcpio",
    "btrfs-progs",
    "dosfstools",
    "cryptsetup",
    "efibootmgr",
    "zram-generator",
    "snapper",
    "snap-pac",
    "pacman-contrib",
    "arch-audit",
    "sbctl",
]

# Subsequent structured package phases installed inside arch-chroot
# (GPU drivers & region OCR packages are adapted dynamically by build_install_phases)
INSTALL_PHASES: dict[str, list[str]] = {
    "Network, Wi-Fi, Bluetooth & Security": [
        "networkmanager",
        "wpa_supplicant",
        "wireless-regdb",
        "bluez",
        "bluez-utils",
        "nftables",
        "apparmor",
        "audit",
        "dnscrypt-proxy",
        "wireguard-tools",
        "rate-mirrors",
    ],
    "Graphics Drivers & Audio": [
        "mesa",
        "intel-media-driver",
        "vulkan-intel",
        "libvpl",
        "vpl-gpu-rt",
        "sof-firmware",
        "pipewire",
        "pipewire-alsa",
        "pipewire-jack",
        "pipewire-pulse",
        "gst-plugin-pipewire",
        "libpulse",
        "wireplumber",
        "alsa-utils",
        "power-profiles-daemon",
        "thermald",
        "fwupd",
        "fwupd-efi",
    ],
    "Desktop Environment (KDE Plasma) & Fonts": [
        "plasma-desktop",
        "plasma-login-manager",
        "plasma-nm",
        "plasma-pa",
        "plasma-systemmonitor",
        "kscreen",
        "bluedevil",
        "kwallet-pam",
        "kwalletmanager",
        "kio-admin",
        "dolphin",
        "spectacle",
        "gwenview",
        "ark",
        "ffmpegthumbs",
        "kdegraphics-thumbnailers",
        "kinfocenter",
        "kdeplasma-addons",
        "breeze-gtk",
        "kde-gtk-config",
        "xdg-desktop-portal-kde",
        "xdg-desktop-portal-gtk",
        "noto-fonts",
        "noto-fonts-cjk",
        "ttf-jetbrains-mono-nerd",
        "ttf-sarasa-gothic",
        "terminus-font",
    ],
    "Terminal, Shell, Core Utilities & Development": [
        "kitty",
        "zsh",
        "zsh-completions",
        "zsh-autosuggestions",
        "zsh-syntax-highlighting",
        "starship",
        "neovim",
        "neovide",
        "git",
        "github-cli",
        "fzf",
        "zoxide",
        "eza",
        "bat",
        "fd",
        "ripgrep",
        "tmux",
        "btop",
        "wl-clipboard",
        "lazygit",
        "lnav",
        "trash-cli",
        "7zip",
        "unzip",
        "zip",
        "rsync",
        "tree",
        "jq",
        "lsof",
        "usbutils",
        "vim",
        "wget",
        "man-db",
        "man-pages",
        "bash-completion",
        "smartmontools",
        "xdg-utils",
        "tesseract-data-eng",
        "tesseract-data-ind",
        "rustup",
        "go",
        "uv",
        "fnm",
        "pnpm",
        "mold",
        "sccache",
        "strace",
        "hyperfine",
    ],
}


def base_packages(hw: hardware.HardwareProfile | None = None) -> list[str]:
    profile = hw or hardware.detect()
    return [*BASE_PACKAGES, *profile.ucode_packages()]


def build_install_phases(
    hw: hardware.HardwareProfile | None = None,
    *,
    regdom: str = DEFAULT_REGDOM,
) -> dict[str, list[str]]:
    profile = hw or hardware.detect()
    audio_and_power = [
        "sof-firmware",
        "pipewire",
        "pipewire-alsa",
        "pipewire-jack",
        "pipewire-pulse",
        "gst-plugin-pipewire",
        "libpulse",
        "wireplumber",
        "alsa-utils",
        "power-profiles-daemon",
        *([] if profile.is_vm else ["thermald"]),
        "fwupd",
        "fwupd-efi",
    ]
    dev_pkgs = [
        pkg
        for pkg in INSTALL_PHASES["Terminal, Shell, Core Utilities & Development"]
        if pkg != "tesseract-data-ind" or regdom.upper() == "ID"
    ]
    return {
        "Network, Wi-Fi, Bluetooth & Security": list(
            INSTALL_PHASES["Network, Wi-Fi, Bluetooth & Security"]
        ),
        "Graphics Drivers & Audio": [*profile.graphics_packages(), *audio_and_power],
        "Desktop Environment (KDE Plasma) & Fonts": list(
            INSTALL_PHASES["Desktop Environment (KDE Plasma) & Fonts"]
        ),
        "Terminal, Shell, Core Utilities & Development": dev_pkgs,
    }

REQUIRED_SERVICES = [
    "NetworkManager.service",
    "NetworkManager-dispatcher.service",
    "plasmalogin.service",
    "apparmor.service",
    "auditd.service",
    "audit-rules.service",
    "nftables.service",
    "dnscrypt-proxy.service",
]

OPTIONAL_SERVICES = [
    "bluetooth.service",
    "power-profiles-daemon.service",
    "thermald.service",
    "systemd-timesyncd.service",
    "systemd-oomd.service",
    "systemd-boot-update.service",
    "fstrim.timer",
    "paccache.timer",
    "snapper-timeline.timer",
    "snapper-cleanup.timer",
    "btrfs-scrub@-.timer",
]

MASKED_SERVICES = [
    "systemd-tpm2-setup.service",
    "systemd-tpm2-setup-early.service",
    "systemd-resolved.service",
    "systemd-resolved-varlink.socket",
    "systemd-resolved-monitor.socket",
]


def target_path(relative: str) -> str:
    return f"{TARGET}/{relative.lstrip('/')}"


def write(relative: str, content: str, mode: int = 0o644) -> None:
    ui.write_text(target_path(relative), content, mode=mode)


def chroot(args: list[str], **kwargs) -> ui.Result:
    return ui.run(["arch-chroot", TARGET, *args], **kwargs)


def pacstrap(packages: list[str], label: str, *, init_keyring: bool = False) -> None:
    ui.info(f"Installing {label} ({len(packages)} packages)")
    cmd = ["pacstrap", "-C", "/etc/pacman.conf"]
    if init_keyring:
        cmd.append("-K")
    cmd.extend([TARGET, *packages])
    ui.run_with_retry(
        cmd,
        attempts=3,
        delay_sec=3.0,
        stream_label=f"pacstrap: {label}",
    )


def _server_count(path: str = "/etc/pacman.d/mirrorlist") -> int:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return 0
    return sum(1 for line in text.splitlines() if line.strip().startswith("Server"))


def select_mirrors(_regdom: str = DEFAULT_REGDOM) -> None:
    ui.info("Selecting HTTPS mirrors with reflector (Singapore & Indonesia)")
    ui.run(["systemctl", "stop", "reflector.service"], check=False)
    if shutil.which("reflector") is None:
        ui.warn("reflector is not present in the live environment; installing it")
        try:
            ui.run(["pacman", "-Sy", "--needed", "--noconfirm", "reflector"])
        except ui.CommandError as exc:
            ui.warn(
                f"Could not install reflector; using the existing mirrorlist: {exc}"
            )
    reflector_cmd = [
        "reflector",
        "--country",
        "Singapore",
        "--country",
        "Indonesia",
        "--protocol",
        "https",
        "--latest",
        "20",
        "--sort",
        "rate",
        "--save",
        "/etc/pacman.d/mirrorlist",
        "--verbose",
    ]
    try:
        ui.run_with_retry(
            reflector_cmd,
            attempts=2,
            delay_sec=2.0,
            stream_label="reflector HTTPS (Singapore, Indonesia)",
        )
    except ui.CommandError as exc:
        ui.warn(f"reflector failed: {exc}")
    count = _server_count()
    if count == 0:
        ui.warn("No mirrors were written; falling back to the official CDN list")
        ui.write_text("/etc/pacman.d/mirrorlist", configs.MIRRORLIST_FALLBACK)
    elif not ui.DRY_RUN:
        text = Path("/etc/pacman.d/mirrorlist").read_text(encoding="utf-8")
        extra = [
            line
            for line in configs.MIRRORLIST_FALLBACK.splitlines()
            if line and line not in text
        ]
        if extra:
            ui.write_text(
                "/etc/pacman.d/mirrorlist",
                "\n".join(extra) + "\n",
                append=True,
            )
    count = _server_count()
    ui.ok(f"Mirrorlist contains {count} server(s)")


def refresh_iso_keyring() -> None:
    """Refresh archlinux-keyring on the live ISO to prevent PGP failures on older ISOs."""
    ui.info("Refreshing archlinux-keyring in live environment")
    try:
        ui.run(["pacman", "-Sy", "--noconfirm", "--needed", "archlinux-keyring"])
    except ui.CommandError as exc:
        ui.warn(f"Could not refresh archlinux-keyring (continuing): {exc}")


def install_base(hw: hardware.HardwareProfile | None = None) -> None:
    pacstrap(base_packages(hw), "base & filesystem stack", init_keyring=True)


def install_phases(
    additional_packages: list[str] | None = None,
    *,
    hw: hardware.HardwareProfile | None = None,
    regdom: str = DEFAULT_REGDOM,
) -> None:
    ui.run_with_retry(
        ["arch-chroot", TARGET, "pacman", "-Sy", "--noconfirm"],
        attempts=3,
        delay_sec=3.0,
        stream_label="Syncing chroot package databases",
    )
    phases = build_install_phases(hw, regdom=regdom)
    for label, packages in phases.items():
        ui.info(f"Installing phase: {label} ({len(packages)} packages)")
        ui.run_with_retry(
            ["arch-chroot", TARGET, "pacman", "-S", "--noconfirm", "--needed", *packages],
            attempts=3,
            delay_sec=3.0,
            stream_label=f"Installing {label}",
        )
    if additional_packages:
        ui.info(
            f"Installing phase: Additional Applications ({len(additional_packages)} packages)"
        )
        ui.run_with_retry(
            [
                "arch-chroot",
                TARGET,
                "pacman",
                "-S",
                "--noconfirm",
                "--needed",
                *additional_packages,
            ],
            attempts=3,
            delay_sec=3.0,
            stream_label="Installing Additional Applications",
        )


def copy_mirrorlist() -> None:
    ui.info("Copying the selected mirrorlist into the new system")
    ui.copy("/etc/pacman.d/mirrorlist", target_path("/etc/pacman.d/mirrorlist"))


def configure_pacman(*, enable_multilib: bool = False) -> None:
    ui.info("Patching /etc/pacman.conf (targeted line edits)")
    ui.patch_file(
        target_path("/etc/pacman.conf"),
        lambda text: patcher.patch_pacman_conf(text, enable_multilib=enable_multilib),
    )
    extra = " + [multilib]" if enable_multilib else ""
    ui.ok(f"pacman.conf patched (Color, ILoveCandy, CheckSpace, VerbosePkgLists, ParallelDownloads{extra})")


def configure_locale(
    hostname: str,
    timezone: str = TIMEZONE,
    *,
    console_font: str = "default8x16",
) -> None:
    ui.info(
        f"Configuring locale, timezone ({timezone}), font ({console_font}) and hostname ({hostname})"
    )
    ui.patch_file(
        target_path("/etc/locale.gen"),
        lambda text: patcher.patch_line(
            text, r"^#?\s*en_US\.UTF-8\s+UTF-8\s*$", "en_US.UTF-8 UTF-8"
        ),
        default_if_missing=configs.LOCALE_GEN,
    )
    write("/etc/locale.conf", configs.LOCALE_CONF)
    write("/etc/vconsole.conf", configs.vconsole_conf(console_font))
    write("/etc/hostname", f"{hostname}\n")
    write("/etc/hosts", configs.hosts(hostname))

    chroot(["locale-gen"])
    chroot(["ln", "-sf", f"/usr/share/zoneinfo/{timezone}", "/etc/localtime"])
    try:
        chroot(["hwclock", "--systohc"])
    except ui.CommandError as exc:
        ui.warn(f"hwclock --systohc failed (continuing): {exc}")
    ui.ok("Locale, timezone and hostname configured")


def create_user(username: str, user_password: str, root_password: str) -> None:
    ui.info(f"Creating user {username} (wheel) with separate root & user passwords")
    chroot(["useradd", "-m", "-G", "wheel", "-s", DEFAULT_SHELL, "--", username])
    chroot(
        ["chpasswd"],
        input_data=f"{username}:{user_password}\nroot:{root_password}\n",
    )
    write("/etc/sudoers.d/10-wheel", configs.SUDOERS_WHEEL, mode=0o440)
    write("/etc/sudoers.d/10-hardening", configs.SUDOERS_HARDENING, mode=0o440)
    write("/etc/sudoers.d/20-umask", configs.SUDOERS_UMASK, mode=0o440)

    if not ui.DRY_RUN:
        sudoers = Path(target_path("/etc/sudoers"))
        if sudoers.exists():
            text = sudoers.read_text(encoding="utf-8")
            if "@includedir /etc/sudoers.d" not in text:
                ui.write_text(sudoers, "@includedir /etc/sudoers.d\n", append=True)
    chroot(["visudo", "-c"])
    ui.ok(f"User {username} and root credentials configured")


def setup_snapper() -> None:
    ui.info("Configuring snapper for root (@snapshots) and home (@home_snapshots)")
    mapper = f"/dev/mapper/{disk.LUKS_NAME}"
    layout = (
        ("root", "/", "/.snapshots", "@snapshots"),
        ("home", "/home", "/home/.snapshots", "@home_snapshots"),
    )

    for cfg_name, subvol_mnt, snap_rel, btrfs_subvol in layout:
        snap_host_dir = target_path(snap_rel)
        ui.run(["umount", snap_host_dir], check=False)
        if not ui.DRY_RUN:
            if os.path.ismount(snap_host_dir):
                raise ui.ArchsetError(
                    f"Failed to unmount {snap_host_dir} before snapper setup."
                )
            if os.path.isdir(snap_host_dir):
                os.rmdir(snap_host_dir)

        cfg_file = target_path(f"/etc/snapper/configs/{cfg_name}")
        if ui.DRY_RUN or not os.path.exists(cfg_file):
            chroot(["snapper", "--no-dbus", "-c", cfg_name, "create-config", subvol_mnt])
        chroot(["btrfs", "subvolume", "delete", snap_rel], check=False)
        ui.mkdir(snap_host_dir)
        ui.run(
            [
                "mount",
                "-o",
                f"subvol={btrfs_subvol},{disk.MOUNT_OPTS}",
                mapper,
                snap_host_dir,
            ]
        )
        ui.patch_file(cfg_file, patcher.patch_snapper_config)

    chroot(["chmod", "0750", "/.snapshots", "/home/.snapshots"])
    chroot(["chown", "root:root", "/.snapshots", "/home/.snapshots"])
    ui.ok("snapper configs patched (root & home, root-only snapshot traversal)")


def enable_services(hw: hardware.HardwareProfile | None = None) -> None:
    profile = hw or hardware.detect()
    ui.info("Enabling required/optional services and masking TPM2 setup units")
    for service in REQUIRED_SERVICES:
        chroot(["systemctl", "enable", service])
    for service in OPTIONAL_SERVICES:
        if service == "thermald.service" and profile.is_vm:
            continue
        try:
            chroot(["systemctl", "enable", service])
        except ui.CommandError as exc:
            ui.warn(f"Could not enable {service}: {exc}")
    for service in MASKED_SERVICES:
        chroot(["systemctl", "disable", service], check=False)
        chroot(["systemctl", "mask", service], check=False)
    ui.ok("Services enabled and masked")


def inject_system_configs(
    hw: hardware.HardwareProfile | None = None,
    *,
    regdom: str = DEFAULT_REGDOM,
) -> None:
    profile = hw or hardware.detect()
    reg_code = regdom.upper()
    ui.info(
        f"Injecting drop-ins, nftables ruleset, and hardware-matched configs ({profile.summary()})"
    )
    for src_rel, dst_abs, mode in configs.SYSTEM_STATIC_FILES:
        write(dst_abs, configs.load_file(src_rel), mode=mode)

    if profile.has_rtw88_wifi:
        src_rel, dst_abs, mode = configs.MODPROBE_RTW88
        write(dst_abs, configs.load_file(src_rel), mode=mode)
    if profile.has_intel_hda:
        src_rel, dst_abs, mode = configs.MODPROBE_AUDIO_HDA
        write(dst_abs, configs.load_file(src_rel), mode=mode)
    if profile.has_nvidia_dgpu:
        ui.warn(
            "Hybrid NVIDIA dGPU detected: blacklisting nouveau/nova_core (Intel-only lockdown=integrity policy)."
        )
        src_rel, dst_abs, mode = configs.MODPROBE_NVIDIA_BLACKLIST
        write(dst_abs, configs.load_file(src_rel), mode=mode)

    # Targeted line-patching on upstream-owned config files (preserving defaults/comments)
    ui.patch_file(
        target_path("/etc/dnscrypt-proxy/dnscrypt-proxy.toml"),
        patcher.patch_dnscrypt_toml,
    )
    ui.patch_file(
        target_path("/etc/conf.d/pacman-contrib"),
        lambda text: patcher.patch_conf_kv(text, "PACCACHE_ARGS", '"-k2"'),
        default_if_missing='PACCACHE_ARGS="-k2"\n',
    )
    ui.patch_file(
        target_path("/etc/conf.d/wireless-regdom"),
        lambda text: patcher.patch_conf_kv(text, "WIRELESS_REGDOM", f'"{reg_code}"'),
        default_if_missing=f'WIRELESS_REGDOM="{reg_code}"\n',
    )
    ui.patch_file(
        target_path("/etc/apparmor/parser.conf"),
        patcher.patch_apparmor_parser_conf,
    )
    if ui.DRY_RUN or Path(target_path("/etc/apparmor.d/wpa_supplicant")).exists():
        ui.patch_file(
            target_path("/etc/apparmor.d/wpa_supplicant"),
            patcher.patch_apparmor_wpa_supplicant,
        )
    if ui.DRY_RUN or Path(target_path("/etc/bluetooth/main.conf")).exists():
        ui.patch_file(
            target_path("/etc/bluetooth/main.conf"),
            patcher.patch_bluetooth_main_conf,
        )
    ui.patch_file(
        target_path("/etc/login.defs"),
        patcher.patch_login_defs,
    )
    ui.patch_file(
        target_path("/etc/pam.d/system-auth"),
        patcher.patch_pam_system_auth,
    )

    # Strip excess btop CAP_DAC_READ_SEARCH & unused SUID bits retroactively for initial install
    chroot(["setcap", "-r", "/usr/bin/btop"], check=False)
    chroot(["chmod", "ug-s", "/usr/bin/ksu", "/usr/bin/mount.cifs"], check=False)

    ui.ok("System drop-ins, nftables, and line-patched configs applied")


def setup_bootloader(
    luks_uuid: str,
    hw: hardware.HardwareProfile | None = None,
) -> None:
    profile = hw or hardware.detect()
    ui.info("Configuring systemd-boot + UKI (mkinitcpio drop-in: systemd + sd-encrypt + sd-luks-askpw)")
    # Drop-in override matched to detected GPU KMS modules
    write(
        configs.MKINITCPIO_DROPIN_DST,
        profile.mkinitcpio_dropin(),
        mode=0o644,
    )
    # Modular kernel command-line drop-ins read by mkinitcpio UKI builder
    write("/etc/cmdline.d/10-root.conf", configs.cmdline_root(luks_uuid), mode=0o644)
    write(
        configs.CMDLINE_SECURITY_DST,
        configs.load_file(configs.CMDLINE_SECURITY_SRC),
        mode=0o644,
    )
    write(
        configs.CMDLINE_BOOT_UI_DST,
        configs.load_file(configs.CMDLINE_BOOT_UI_SRC),
        mode=0o644,
    )

    # Ensure stale /etc/kernel/cmdline does not shadow /etc/cmdline.d/*.conf
    if not ui.DRY_RUN:
        Path(target_path("/etc/kernel/cmdline")).unlink(missing_ok=True)

    # Targeted line-patch on /etc/mkinitcpio.d/linux.preset (preserves comments)
    ui.patch_file(
        target_path("/etc/mkinitcpio.d/linux.preset"),
        lambda text: patcher.patch_linux_preset(text, fallback=True),
    )

    ui.mkdir(target_path("/boot/EFI/Linux"))

    try:
        chroot(["bootctl", "--variables=yes", "install"])
    except ui.CommandError as exc:
        ui.warn(f"bootctl with EFI variables failed; retrying without them: {exc}")
        try:
            chroot(["bootctl", "--variables=no", "install"])
        except ui.CommandError as exc2:
            ui.warn(f"bootctl without EFI variables failed; retrying plainly: {exc2}")
            chroot(["bootctl", "install"])

    ui.patch_file(
        target_path("/boot/loader/loader.conf"),
        patcher.patch_loader_conf,
        default_if_missing=configs.LOADER_CONF,
    )

    ui.info("Compiling hardened LUKS TUI password agent")
    ui.mkdir(target_path("/usr/local/lib/systemd"))
    chroot(configs.ASKPW_CC_ARGS)
    chroot(["strip", "--strip-unneeded", configs.ASKPW_BIN_DST])
    chroot(["chmod", "0755", configs.ASKPW_BIN_DST])

    chroot(["mkinitcpio", "-P"], stream_label="Building UKI images (mkinitcpio -P)")

    if not ui.DRY_RUN:
        for leftover in (
            target_path("/boot/initramfs-linux.img"),
            target_path("/boot/initramfs-linux-fallback.img"),
        ):
            try:
                Path(leftover).unlink(missing_ok=True)
            except OSError as exc:
                ui.warn(f"Could not remove leftover {leftover}: {exc}")

    ui.ok("systemd-boot installed and sd-encrypt UKI built")


def inject_user_configs(username: str, hostname: str) -> None:
    ui.info(
        f"Injecting dotfiles (zsh, kitty, KDE, GTK, fontconfig) and cloning nvim for {username}"
    )
    home = f"/home/{username}"

    for src_rel, home_rel, mode in configs.USER_STATIC_FILES:
        write(f"{home}/{home_rel}", configs.load_file(src_rel), mode=mode)

    chroot(["ln", "-sfn", ".config/zsh/.zshenv", f"{home}/.zshenv"])

    for rel_dir in (
        ".config/zsh/plugin",
        ".cache/zsh",
        ".local/state/zsh",
        ".local/state/python",
        "archset",
    ):
        ui.mkdir(target_path(f"{home}/{rel_dir}"))

    # Clone full public Neovim config (already includes sudoedit.lua); fallback if offline
    nvim_dir = f"{home}/.config/nvim"
    if ui.DRY_RUN or not Path(target_path(nvim_dir)).exists():
        try:
            chroot(
                [
                    "git",
                    "clone",
                    "--depth=1",
                    configs.NVIM_REPO_URL,
                    nvim_dir,
                ],
                timeout=90,
            )
            ui.ok(f"Cloned Neovim config from {configs.NVIM_REPO_URL}")
        except ui.CommandError as exc:
            ui.warn(
                f"Could not clone {configs.NVIM_REPO_URL}; writing fallback sudoedit.lua: {exc}"
            )
            write(f"{nvim_dir}/sudoedit.lua", configs.NVIM_SUDOEDIT_LUA)

    if not ui.DRY_RUN and not Path(target_path(f"{nvim_dir}/sudoedit.lua")).exists():
        ui.warn("Neovim config missing sudoedit.lua; writing fallback sudoedit.lua")
        write(f"{nvim_dir}/sudoedit.lua", configs.NVIM_SUDOEDIT_LUA)

    # Install fzf-tab plugin into ~/.config/zsh/plugin/fzf-tab
    fzf_tab_dir = f"{home}/.config/zsh/plugin/fzf-tab"
    if ui.DRY_RUN or not Path(target_path(fzf_tab_dir)).exists():
        try:
            chroot(
                [
                    "git",
                    "clone",
                    "--depth=1",
                    configs.FZF_TAB_REPO_URL,
                    fzf_tab_dir,
                ],
                timeout=60,
            )
        except ui.CommandError as exc:
            ui.warn(f"Could not clone fzf-tab (continuing without it): {exc}")

    write(
        f"{home}/.config/git/config",
        configs.gitconfig(username, f"{username}@{hostname}"),
    )

    try:
        chroot(
            [
                "starship",
                "preset",
                "nerd-font-symbols",
                "-o",
                f"{home}/.config/starship.toml",
            ]
        )
    except ui.CommandError as exc:
        ui.warn(f"starship preset failed; writing fallback configuration: {exc}")
        write(f"{home}/.config/starship.toml", configs.STARSHIP_FALLBACK)

    chroot(["chown", "-R", f"{username}:{username}", home])
    chroot(["chmod", "700", home])
    ui.ok("User dotfiles and desktop appearance applied")


def finalize_dns_symlink() -> None:
    """Write static /etc/resolv.conf for standalone dnscrypt-proxy AFTER chroot ops finish."""
    ui.info("Finalizing static /etc/resolv.conf for standalone dnscrypt-proxy (127.0.0.1:53)")
    resolv_path = Path(target_path("/etc/resolv.conf"))
    if not ui.DRY_RUN and (resolv_path.is_symlink() or resolv_path.exists()):
        resolv_path.unlink(missing_ok=True)
    write("/etc/resolv.conf", configs.RESOLV_CONF, mode=0o644)
    ui.ok("/etc/resolv.conf written for standalone dnscrypt-proxy")


def verify(username: str) -> None:
    ui.info("Verifying the installation")
    if ui.DRY_RUN:
        ui.warn("Dry run enabled; verification skipped")
        return

    home = f"{TARGET}/home/{username}"
    required = {
        target_path("/etc/fstab"): "fstab",
        target_path(configs.MKINITCPIO_DROPIN_DST): "mkinitcpio sd-encrypt drop-in",
        target_path("/etc/cmdline.d/10-root.conf"): "root LUKS cmdline drop-in",
        target_path(configs.CMDLINE_SECURITY_DST): "security cmdline drop-in",
        target_path(configs.CMDLINE_BOOT_UI_DST): "quiet boot UI & no-TPM2 cmdline drop-in",
        target_path("/boot/EFI/Linux/arch-linux.efi"): "default unified kernel image",
        target_path("/boot/loader/loader.conf"): "systemd-boot loader.conf",
        target_path("/etc/snapper/configs/root"): "snapper root config",
        target_path("/etc/snapper/configs/home"): "snapper home config",
        target_path("/etc/udev/rules.d/50-usb-hid-nosuspend.rules"): "USB HID nosuspend udev rule",
        target_path("/etc/nftables.conf"): "nftables configuration",
        target_path("/etc/sysctl.d/99-knsfd.conf"): "sysctl hardening config",
        target_path("/etc/sudoers.d/10-hardening"): "sudoers PTY & timeout hardening",
        target_path("/etc/sudoers.d/20-umask"): "sudoers 0022 umask override",
        target_path("/etc/polkit-1/rules.d/10-wheel-auth.rules"): "polkit wheel auth policy",
        target_path("/etc/pacman.d/hooks/99-security-strip-caps-suid.hook"): "pacman cap/SUID strip hook",
        target_path("/etc/audit/rules.d/30-archset.rules"): "auditd security ruleset",
        target_path("/etc/security/limits.d/10-coredump.conf"): "PAM limits core dump disable",
        target_path("/etc/modprobe.d/blacklist-unused.conf"): "unused protocol & FireWire blacklist",
        target_path("/etc/luks-askpw.conf"): "luks-askpw TUI customization config",
        target_path("/etc/initcpio/install/sd-luks-askpw"): "sd-luks-askpw mkinitcpio TUI hook",
        target_path(configs.ASKPW_SRC_DST): "luks-askpw C source",
        target_path(configs.ASKPW_BIN_DST): "luks-askpw compiled binary",
        target_path(
            "/etc/systemd/system/wpa_supplicant.service.d/10-hardening.conf"
        ): "wpa_supplicant systemd sandbox drop-in",
        target_path("/etc/apparmor.d/local/wpa_supplicant"): "AppArmor wpa_supplicant local override",
        target_path("/etc/NetworkManager/dispatcher.d/10-enforce-no-ipv6.sh"): "NM IPv6 disable hook",
        f"{home}/.zshenv": "zsh .zshenv symlink",
        f"{home}/.config/zsh/.zshenv": "zsh XDG .zshenv",
        f"{home}/.config/zsh/.zshrc": "zsh XDG .zshrc",
        f"{home}/.config/environment.d/10-env.conf": "systemd user environment config",
        f"{home}/.config/nvim/sudoedit.lua": "neovim sudoedit config",
        f"{home}/.local/share/cargo/config.toml": "cargo mold config",
        f"{home}/.config/git/config": "XDG git configuration",
        f"{home}/.config/kitty/kitty.conf": "kitty configuration",
        f"{home}/.config/npm/npmrc": "npm ignore-scripts security config",
        f"{home}/.config/kdeglobals": "KDE globals & theme",
        f"{home}/.local/share/color-schemes/BreezeDarkMod.colors": "BreezeDarkMod color scheme",
        f"{home}/.config/starship.toml": "starship configuration",
    }
    missing = [label for path, label in required.items() if not os.path.exists(path)]
    if missing:
        raise ui.ArchsetError(
            "Installation verification failed; missing: " + ", ".join(missing)
        )

    fstab = Path(target_path("/etc/fstab")).read_text(encoding="utf-8")
    if "subvol=/@" not in fstab:
        raise ui.ArchsetError("fstab does not reference the root btrfs subvolume.")

    root_cmd = Path(target_path("/etc/cmdline.d/10-root.conf")).read_text(encoding="utf-8")
    if "rd.luks.name=" not in root_cmd:
        raise ui.ArchsetError("10-root.conf does not contain rd.luks.name= for sd-encrypt.")

    # AppArmor v4 unix-chkpwd requires /etc/shadow & /etc/gshadow to be readable by root
    # and never world-accessible (allows 0600, 0400, or 0640; blocks 0000 and world-readable).
    for shadow_rel in ("/etc/shadow", "/etc/gshadow"):
        shadow_path = Path(target_path(shadow_rel))
        if not shadow_path.exists():
            raise ui.ArchsetError(
                f"Installation verification failed; missing: {shadow_rel}"
            )
        mode = shadow_path.stat().st_mode & 0o777
        if (mode & 0o400) == 0 or (mode & 0o007) != 0:
            raise ui.ArchsetError(
                f"{shadow_rel} has unsafe mode {oct(mode)} (must be root-readable and not world-accessible)."
            )

    shell = chroot(["getent", "passwd", username], check=False).stdout.strip()
    if DEFAULT_SHELL not in shell:
        raise ui.ArchsetError(f"Default shell for {username} is not zsh.")

    ui.ok("Installation verified")


def export_logs(log_path: str | Path | None, username: str) -> None:
    """Copy raw command+output log into /var/log/archset and /home/<user>/archset/setup.log."""
    if ui.DRY_RUN or log_path is None:
        return
    src = Path(log_path)
    if not src.exists():
        return

    sys_dest = Path(target_path("/var/log/archset"))
    user_dest_dir = Path(target_path(f"/home/{username}/archset"))
    user_dest_file = user_dest_dir / "setup.log"

    try:
        sys_dest.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, sys_dest / src.name)
        os.chmod(sys_dest / src.name, 0o600)
        ui.ok(f"System installation log copied to {sys_dest / src.name}")
    except OSError as exc:
        ui.warn(f"Could not copy log to {sys_dest}: {exc}")

    try:
        user_dest_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, user_dest_file)
        os.chmod(user_dest_file, 0o600)
        chroot(["chown", "-R", f"{username}:{username}", f"/home/{username}/archset"], check=False)
        ui.ok(f"Raw user log exported to /home/{username}/archset/setup.log (0600)")
    except OSError as exc:
        ui.warn(f"Could not export user log to {user_dest_file}: {exc}")
