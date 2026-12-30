from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from krlib.config import Device, ConfigError
from krlib.build import write_providers


class InTreeLTO(unittest.TestCase):
    def test_output_location(self):
        d = SimpleNamespace(base=Path('/src'), out=Path('/src'), arch='arm64', build={})
        self.assertEqual(Device.make(d, "modules"), ['make', '-C', '/src', 'ARCH=arm64', 'modules'])
        d.out = Path('/output')
        self.assertIn('O=/output', Device.make(d, 'modules'))

    def test_suffix_preserves_owner_exclusion(self):
        with TemporaryDirectory() as folder:
            dev = SimpleNamespace(work=Path(folder), build={'provider_suffix': '.lto'})
            vendor = {'api': ('client-a', 23, 'EXPORT_SYMBOL', '')}
            path = write_providers(dev, vendor, "crc symbol module export", ['client_a', 'b'])
            self.assertFalse((path/'client_a.symvers').read_text())
            self.assertIn('client-a.lto', (path/'b.symvers').read_text())
            dev.build.clear()
            write_providers(dev, vendor, "crc symbol module export", ['b'])
            self.assertNotIn('.lto', (path/'b.symvers').read_text())
            dev.build.update(provider_suffix='/unknown')
            with self.assertRaises(ConfigError):
                write_providers(dev, vendor, "crc symbol module export", ['b'])
