from collections import defaultdict
from pathlib import Path
import subprocess
import tempfile
import unittest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krlib import elfmod, module_bodies as mb, module_locals as ml
from krlib.config import ConfigError
from krlib.module_anchors import apply


class TestPublicEntries(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.stock, _ = self.make("stock", strip=True)

    def make(self, tag, *, strip=False, swap=False, extra=False, changed=False, table=False):
        work = self.root/tag
        work.mkdir()
        objects = []
        owners = defaultdict(list)
        for part in ('left', 'right', 'end'):
            path = work/(part+'.c')
            text = """struct table { int (*call)(void); unsigned int n; };
struct root { const struct table *table; };
"""
            if part == 'left':
                text += 'static const char meta[] __attribute__((used,section(".modinfo"))) = "name=fixture";\n'
            if part == 'end':
                text += 'int begin_end(void) { return 7; }\n'
            else:
                val = (10 if part == 'left' else 20) + int(changed and part=='left')
                value = 5+int(table and part=='left')
                text += f"""extern struct root ptr_{part};
struct root *begin_{part}(void) {{ return &ptr_{part}; }}
static int handler(void) {{ return {val}; }}
static const struct table ops = {{ handler, {value} }};
struct root ptr_{part} = {{ &ops }};
"""
                if extra and part=='left':
                    text += 'static int __attribute__((used)) extra_local(void) { return 1; }\n'
            path.write_text(text)
            obj = path.with_suffix('.o')
            subprocess.run(['clang','--target=arm-linux-gnueabihf','-O2','-marm','-fno-pic',
                            '-ffreestanding','-c',path,'-o',obj],check=True)
            objects.append(obj)
            for key in elfmod.Module(obj).functions:
                owners[key].append('x/'+path.name)
        if swap:
            objects[0], objects[1] = objects[1], objects[0]
        ko = work/'fixture.ko'
        subprocess.run(['ld.lld','-r',*objects,'-o',ko],check=True)
        if strip:
            subprocess.run(['arm-linux-gnueabihf-objcopy','--strip-debug',ko],check=True)
        return ko, owners

    def probe(self, paths, prior=None):
        other,owners = paths
        a,b = mb.Index(self.stock,'fixture'), mb.Index(other,'fixture')
        old = ml.bind(a,b)
        self.assertNotIn("handler@left.c",old)
        self.assertIn(mb.verify(a,b,('.text','begin_left'))['status'], ('unresolved','relocation-diff'))
        results = apply(a,b,self.stock,other,owners,prior or old)
        return a,b,results

    def test_qualified_references(self):
        a,b,records = self.probe(self.make('normal'))
        self.assertEqual(set(records), {'handler@left.c','handler@right.c'})
        self.assertEqual(records['handler@left.c']['before'],'begin_left')
        self.assertEqual(records['handler@left.c']['after'],'begin_right')
        owned = ml.owned_functions(records,{('.text','handler'): ['x/left.c','x/right.c']})
        self.assertEqual(len(owned),2)
        for name in ['begin_left','begin_right',*records]:
            self.assertEqual(mb.verify(a,b,('.text',name))['status'],'agree',name)
        self.assertEqual(len(a.children),2)
        self.assertEqual(a.children,b.children)
        self.assertEqual(mb.verify(a,b,('.text','handler'))['status'],'ambiguous')

    def test_unsupported_intervals(self):
        for option in ('swap','extra','strip'):
            a,b,result = self.probe(self.make(option,**{option:True}))
            self.assertNotIn('handler@left.c',result)
        for key in ('begin_left','handler'):
            other,owners = self.make(key)
            owners['.text',key].append('y/left.c')
            a,b,result=self.probe((other,owners))
            self.assertNotIn('handler@left.c',result)

    def test_no_credit_by_association(self):
        a,b,result = self.probe(self.make('changed',changed=True))
        self.assertEqual(mb.verify(a,b,('.text','handler@left.c'))['status'],'code-diff')
        self.assertEqual(mb.verify(a,b,('.text','handler@right.c'))['status'],'agree')
        self.assertEqual(mb.verify(a,b,('.text','begin_left'))['status'],'agree')
        a,b,result = self.probe(self.make('table',table=True))
        self.assertNotEqual(mb.verify(a,b,('.text','begin_left'))['status'],'agree')
        self.assertEqual(mb.verify(a,b,('.text','begin_right'))['status'],'agree')

    def test_conflicting_claim(self):
        with self.assertRaises(ConfigError):
            self.probe(self.make('conflict'),{'handler@left.c':dict(stock=123,trial=234,section='.text')})


if __name__=='__main__':
    unittest.main()
