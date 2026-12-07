import pytest


@pytest.fixture
def image_runtime_fields():
    def fields(variant, architecture):
        if variant == "alpine":
            return {"imageVariant": variant,
                    "osPackageArchitecture": {"amd64": "x86_64", "arm64": "aarch64"}[architecture]}
        machine = {"amd64": "Advanced Micro Devices X86-64", "arm64": "AArch64"}[architecture]
        return {
            "imageVariant": variant,
            "osPackageArchitecture": architecture,
            "exposedPorts": ["20017/tcp", "20019/tcp", "20020/udp"],
            "debianRuntime": {"distribution": "debian", "versionId": 13, "glibc": "2.41", "caCertificates": 140,
                              "caCertificatesSha256": "e" * 64, "binaries": {
                                  name: {"elfMachine": machine, "minimumGlibc": "2.38", "linkedLibraries": ["libc.so.6"]}
                                  for name in ("emulebb-rust", "emulebb-profile-init")}},
        }
    return fields
