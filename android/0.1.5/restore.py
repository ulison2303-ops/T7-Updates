"""Reassemble an existing signed TGD release. No network or signing keys required."""
import gzip
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent
FULL_SIZE = 210388856
DIGEST = 'd49012125819da4633b04cf39eceaa61e368dd89e925fe95f184d9ce1400cc93'
SEED = '818ed415a0fbf03fc49290de550cbe79a66777614fddc4d30fe01dfe148d98eb'
LAST = '06d6e2beae9333a5d5dc452843ae3f833458ed485be9779366f8bed81e7be447'
PARTS = [
 [
  "TGD-0.0.5-00.bin",
  19922944,
  "c28f7a904343eba003560a9d3349667ba9eddb5e"
 ],
 [
  "TGD-0.0.5-01.bin",
  19922944,
  "250360cc9021fcfe39e4d7b73a49e002bd8afdd7"
 ],
 [
  "TGD-0.0.5-02.bin",
  19922944,
  "f19ea98230867e7d67ed441f3c5e568e1a3e48d3"
 ],
 [
  "TGD-0.0.5-03.bin",
  19922944,
  "e6a8dda0f1d8800df214414cae0cf202cb266004"
 ],
 [
  "TGD-0.0.5-04.bin",
  19922944,
  "d3c382b191cfa1677eb3a03ad48e0a575de8ac0e"
 ],
 [
  "TGD-0.0.5-05.bin",
  19922944,
  "fc681a7098059a93c813f3396ceaca2fa411da72"
 ],
 [
  "TGD-0.0.5-06.bin",
  19922944,
  "da19ae18ff7381cd857645d652ab154f382e11d2"
 ],
 [
  "TGD-0.0.5-07.bin",
  19922944,
  "edb222faad4ce7cdea8f663034499ec63ec5726e"
 ],
 [
  "TGD-0.0.5-08.bin",
  19690860,
  "e79d90a65f5708943d450246fa210aac782c8987"
 ],
 [
  "TGD-49-65-00-42e52f7bc243.bin",
  7042,
  "13348a53f2a97ccd319e235d00be0c9a40226676"
 ],
 [
  "TGD-49-65-01-72432eba4e29.bin",
  3756723,
  "443a24f672ed2055427c3c2db61bfc0a756a88b1"
 ],
 [
  "TGD-49-65-02-dd9d1e366371.bin",
  507,
  "a3e8eeb319e1edae6c4fa59b95f4f2ffb3d28969"
 ],
 [
  "TGD-49-65-03-cbccfd56efcf.bin",
  2331882,
  "f3399642346ec74ec59dc55bdad84b8e94a3baa1"
 ],
 [
  "TGD-49-65-04-016cd116279c.bin",
  1814,
  "3be4e8e6d7b39aca79dd8b3f56d65914018394e2"
 ],
 [
  "TGD-49-65-05-3148c3da336e.bin",
  1441688,
  "26e5d1eec88033c52aeada502a7101702b06bd42"
 ],
 [
  "TGD-49-65-06-c57ddb0e641f.bin",
  1308,
  "b082bca7a02883014d49c6f3d3319b1d27bd16cb"
 ],
 [
  "TGD-49-65-07-ef459f418fbe.bin",
  1017427,
  "3e238a3f7e443ca6177acbe860591dd05729331b"
 ],
 [
  "TGD-49-65-08-7420baaa8776.bin",
  2205,
  "55371126113662a6fb05998e7c72c9e5e08ff7b8"
 ],
 [
  "TGD-49-65-09-407ba7358542.bin",
  2079571,
  "40c25fcb1ef6d88f484e3b9904414ab6903840ca"
 ],
 [
  "TGD-49-65-10-d0ef295bfc0b.bin",
  1465925,
  "f92fd5ee7ecbcede6934090e66273ffe60860c25"
 ],
 [
  "TGD-49-65-11-4278a79bc9a7.bin",
  4796,
  "7807f61193bd251059d245fe82f6f29ef9ec56de"
 ],
 [
  "TGD-49-65-12-e305dddd803b.bin",
  1475323,
  "eadd3463c334be60269fc5b01acbffb0c0b87fe9"
 ],
 [
  "TGD-49-65-13-b0d4e6ee399d.bin",
  52110,
  "d499affbdf166ce9d8a42d434fd3bd5c1c6a119f"
 ],
 [
  "TGD-49-65-14-4235a7156dcd.bin",
  1842695,
  "5661c4d110ec76ed442298a0c196b11829948b5c"
 ],
 [
  "TGD-49-65-15-e59a43a254ee.bin",
  133,
  "a959e19e16d5fca579902f53999a3ce113b47501"
 ],
 [
  "TGD-49-65-16-84b45da90a24.bin",
  5613924,
  "9cd638c1e428ba6f0e97bab7772b757dfa5838a5"
 ],
 [
  "TGD-49-65-17-af01576122e7.bin",
  72,
  "f8ed65d242a3b5b6613e6ef438e86640b9ade40a"
 ],
 [
  "TGD-49-65-18-7cdb56931b91.bin",
  987488,
  "50a05bc38f51ab20394247f19e4fd56a2084a229"
 ],
 [
  "TGD-49-65-19-4d3f447bfa4c.bin",
  4427,
  "00895d352213cc16ceca8b77c4a7352d9d164135"
 ],
 [
  "TGD-49-65-20-fd6ca5ebcf3e.bin",
  571226,
  "a124f90924f4532549dcfe8fa8b2282b576bf6c0"
 ],
 [
  "TGD-49-65-21-572b49eda1db.bin",
  75,
  "d7bd684ddb985509e8565f6058be9844a5af01c2"
 ],
 [
  "TGD-49-65-22-3bb86b37d8da.bin",
  351449,
  "adfbb904f265c8bdc9f13431c90e717c8f36a202"
 ],
 [
  "TGD-49-65-23-881a00caa276.bin",
  77,
  "a3756a3587e7dc7fea5c63a228a9b3b92ce8ea66"
 ],
 [
  "TGD-49-65-24-584aa20646e2.bin",
  855758,
  "505b49db85688ccca0cc9de56e192b4b0dfb83f2"
 ],
 [
  "TGD-49-65-25-5b07bf1c7f9b.bin",
  75,
  "969706a7888ab1b3a1c78e98336fc97aa19c6d37"
 ],
 [
  "TGD-49-65-26-42e28b00ca71.bin",
  701488,
  "dfeb1ba18ee9aa14878c6601ad7d927c791ac2ac"
 ],
 [
  "TGD-49-65-27-531f9b101f0e.bin",
  28679,
  "8641edc770a4f850ddb5a27c02c5460a7df3b7e3"
 ],
 [
  "TGD-49-65-28-117097ee9e2c.bin",
  265582,
  "dbd74918032fbd68f7db1553f0dc87c297902089"
 ],
 [
  "TGD-49-65-29-4885cec2905d.bin",
  46792,
  "d97d5ce76bbcbeec81c5ee382d2af13a1c46325f"
 ],
 [
  "TGD-49-65-30-c5aa447d362d.bin",
  8000000,
  "f27e05fbe3d63070a87ae73799134d42f2ed9246"
 ],
 [
  "TGD-49-65-31-3a32336aab26.bin",
  4570013,
  "f7904aafbf3960fd09e1d417ef80bc47a4be1ffc"
 ],
 [
  "TGD-49-65-32-1d8415d0dfa5.bin",
  189954,
  "74971b95a2dbb78fee4f99e5d82cd8c07174ebd1"
 ],
 [
  "TGD-49-65-33-f7d3e9f3beb1.bin",
  1971389,
  "b2e5d9682ec458468ed7fdaded7fde8ea0471814"
 ],
 [
  "TGD-49-65-34-0e9fd1ef455f.bin",
  37016,
  "de2b60911ea1d7f4a0e864707d3a2f6253cec17e"
 ],
 [
  "TGD-49-65-35-3244ec8aaad1.bin",
  246023,
  "eafa6a1f38ba6d6e4f53396e9eea1e65a87b0d9a"
 ],
 [
  "TGD-49-65-36-3dfc6f6e3eed.bin",
  237603,
  "a27987d73f801aa919c56137c48fbc3a50a30a20"
 ],
 [
  "TGD-49-65-37-30b04762538a.bin",
  3441641,
  "3f856b380724dafc748218d945a82043744547bd"
 ],
 [
  "TGD-49-65-38-599cbc5650e4.bin",
  254799,
  "141bbc8a2c6a9a82fd1b745ea03aa7e1ff2a754d"
 ],
 [
  "TGD-49-65-39-4a39cd16f82b.bin",
  893695,
  "995116bc8589b4f6db510aa7550e78ccf9191e9b"
 ],
 [
  "TGD-49-65-40-777182903378.bin",
  3683494,
  "a240703789a2b6a0ac14ac789b8f3baef0eb4f4e"
 ],
 [
  "TGD-49-65-41-d0db6104ca47.bin",
  60368,
  "a0ba2abe24e1bfa16258c25fbb94f8e410cb1fa5"
 ],
 [
  "TGD-63-65-00-cb2fcc536fa8.bin",
  199353,
  "04b5b1c2cc7daec13cd9ad596fc6b33c5f51c71f"
 ],
 [
  "TGD-63-65-01-3244ec8aaad1.bin",
  246023,
  "eafa6a1f38ba6d6e4f53396e9eea1e65a87b0d9a"
 ],
 [
  "TGD-63-65-02-7493d6ef1120.bin",
  170367,
  "42bf9ac7274ae0aa43d924152274c50ec96e27cf"
 ],
 [
  "TGD-63-65-03-30b04762538a.bin",
  3441641,
  "3f856b380724dafc748218d945a82043744547bd"
 ],
 [
  "TGD-63-65-04-75d87329fb36.bin",
  121573,
  "7ae1d9f56aa95eeb26c001aefe5d16021c21ad29"
 ]
]


def read_parts(prefix):
    total = bytearray()
    for name, size, oid in sorted(PARTS):
        if not name.startswith(prefix):
            continue
        data = (ROOT / name).read_bytes()
        if len(data) != size or hashlib.sha1(f'blob {size}\0'.encode() + data).hexdigest() != oid:
            raise ValueError(f'Bad Git object {name}')
        total.extend(data)
    if not total:
        raise ValueError('Missing files')
    return total


def restore():
    if len(sys.argv) == 1:
        src = read_parts('TGD-0.0.5-')
        patch = read_parts('TGD-49-65-')
        expected = SEED
    else:
        src = pathlib.Path(sys.argv[1]).read_bytes()
        patch = read_parts('TGD-63-65-')
        expected = LAST
    if hashlib.sha256(src).hexdigest() != expected:
        raise ValueError('Wrong base APK')
    code = memoryview(gzip.decompress(patch))
    if code[:4] != b'TGD1':
        raise ValueError('Wrong patch format')
    buf = bytearray()
    i = 4
    while i < len(code):
        offset, count = struct.unpack_from('>ii', code, i)
        i += 8
        if not 0 < count <= FULL_SIZE - len(buf):
            raise ValueError('Wrong block size')
        if offset == -1:
            block = code[i:i+count]
            i += count
        elif offset >= 0:
            block = memoryview(src)[offset:offset+count]
        else:
            raise ValueError('Bad offset')
        if len(block) != count:
            raise ValueError('Short block')
        buf.extend(block)
    if i != len(code) or len(buf) != FULL_SIZE or hashlib.sha256(buf).hexdigest() != DIGEST:
        raise ValueError('APK verification failed')
    output = ROOT / 'TGD_0.1.5_A.apk'
    if not output.exists():
        with output.open('xb') as f:
            f.write(buf)
    if hashlib.sha256(output.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('Existing file does not match the release')
    print(f'{DIGEST}  {output.name}')


if __name__ == '__main__':
    restore()


