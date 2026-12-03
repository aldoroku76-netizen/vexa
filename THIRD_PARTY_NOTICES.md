# Third-Party Notices & Upstream Attribution

**VEXA Forensic Hub** is strictly an orchestration hub, desktop workstation UI,
correlation layer, and Python automation wrapper created by **Timotius**.
VEXA claims **no ownership or authorship** over any external reverse-engineering
or memory-forensics engine orchestrated from the external `bin/` directory.

| Component | Upstream Author(s) | License | Repository |
| :--- | :--- | :--- | :--- |
| **Detect-It-Easy (`diec`)** | horsicq | MIT License | [https://github.com/horsicq/Detect-It-Easy](https://github.com/horsicq/Detect-It-Easy) |
| **PE-bear (`PE-bear`, `SIG.txt`, `bearparser`)** | hasherezade | GPL-2.0 License | [https://github.com/hasherezade/pe-bear](https://github.com/hasherezade/pe-bear) |
| **Capstone Disassembly Engine** (used by PE-bear) | Nguyen Anh Quynh / Capstone Contributors | BSD 3-Clause License | [https://github.com/capstone-engine/capstone](https://github.com/capstone-engine/capstone) |
| **PE-sieve (`pe-sieve64`)** | hasherezade | BSD 2-Clause License | [https://github.com/hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve) | 
| **UPX (`upx.exe`)** | Markus Oberhumer, Laszlo Molnar & John Reiser | GPL-2.0 License | [https://github.com/upx/upx](https://github.com/upx/upx) |
| **Lenis** (`lenis.min.js`, `lenis.css` vendored offline) | Darkroom Engineering | MIT License | [https://github.com/darkroomengineering/lenis](https://github.com/darkroomengineering/lenis) |

---

## Component Separation Notes

- External binaries placed under `bin/` (`diec.exe`, `PE-bear.exe`, `SIG.txt`,
  `pe-sieve64.exe`, `upx.exe`, and their upstream Qt/signature dependencies) are **NOT**
  compiled into `VEXA_Forensic_Suite.exe`.
- Keeping `bin/` outside the PyInstaller executable preserves clean license
  separation (including GPL-2.0 for PE-bear alongside MIT/BSD components) and
  allows analysts to update external engines independently.
- Refer to the upstream repositories above or the upstream `LICENSE` files
  inside each `bin/` subfolder for full legal license texts.
