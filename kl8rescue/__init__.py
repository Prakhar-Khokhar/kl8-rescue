"""KL8 Rescue - recovery console for the Tecno KL8 (MediaTek MT6835, UFS).

Combines the BROM auth chain, the DA2 SLA bypass, scatter-based flashing,
readback verification, partition dumping, AVB/preloader checks and expdb log
decoding into one CLI/TUI tool.  See README.md and docs/ for the full manual.
Vendor assets (da1.bin, da2.bin, v5_auth) are supplied locally; see
``kl8rescue/assets/README.md``.
"""

from .constants import VERSION, APP_NAME

__all__ = ["VERSION", "APP_NAME", "__version__"]
__version__ = VERSION
