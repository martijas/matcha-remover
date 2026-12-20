"""
Entry point used by PyInstaller (see matcha_remover.spec).

Kept outside the package so PyInstaller imports `matcha_remover` as a real
package, which keeps the relative imports inside it working.
"""
from matcha_remover.gui import main

if __name__ == "__main__":
    main()
