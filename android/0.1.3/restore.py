"""Reassemble an existing signed TGD release. No network or signing keys required."""
import gzip
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent
FULL_SIZE = 206824538
DIGEST = '06d6e2beae9333a5d5dc452843ae3f833458ed485be9779366f8bed81e7be447'
SEED = '818ed415a0fbf03fc49290de550cbe79a66777614fddc4d30fe01dfe148d98eb'
LAST = '12c06e2a48f298bc0235a81bfe3d2c70fc31688ed14e8325b9dab0323929327c'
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
  "TGD-49-63-00-06333008b99c.bin",
  7064,
  "ff060c796592ab31381a2850e39f0d7dcf4eb10e"
 ],
 [
  "TGD-49-63-01-72432eba4e29.bin",
  3756723,
  "443a24f672ed2055427c3c2db61bfc0a756a88b1"
 ],
 [
  "TGD-49-63-02-dd9d1e366371.bin",
  507,
  "a3e8eeb319e1edae6c4fa59b95f4f2ffb3d28969"
 ],
 [
  "TGD-49-63-03-cbccfd56efcf.bin",
  2331882,
  "f3399642346ec74ec59dc55bdad84b8e94a3baa1"
 ],
 [
  "TGD-49-63-04-06c7079cfbef.bin",
  2177,
  "9bcf8bfe43c4f0129f0f30e66bc33a2c99e7acf2"
 ],
 [
  "TGD-49-63-05-3148c3da336e.bin",
  1441688,
  "26e5d1eec88033c52aeada502a7101702b06bd42"
 ],
 [
  "TGD-49-63-06-c57ddb0e641f.bin",
  1308,
  "b082bca7a02883014d49c6f3d3319b1d27bd16cb"
 ],
 [
  "TGD-49-63-07-ef459f418fbe.bin",
  1017427,
  "3e238a3f7e443ca6177acbe860591dd05729331b"
 ],
 [
  "TGD-49-63-08-07aea3d95b32.bin",
  2572,
  "57f9c4727891f9745836aa3a1960569b5916b7c3"
 ],
 [
  "TGD-49-63-09-407ba7358542.bin",
  2079571,
  "40c25fcb1ef6d88f484e3b9904414ab6903840ca"
 ],
 [
  "TGD-49-63-10-d0ef295bfc0b.bin",
  1465925,
  "f92fd5ee7ecbcede6934090e66273ffe60860c25"
 ],
 [
  "TGD-49-63-11-4278a79bc9a7.bin",
  4796,
  "7807f61193bd251059d245fe82f6f29ef9ec56de"
 ],
 [
  "TGD-49-63-12-e305dddd803b.bin",
  1475323,
  "eadd3463c334be60269fc5b01acbffb0c0b87fe9"
 ],
 [
  "TGD-49-63-13-fa08d48ba783.bin",
  52182,
  "8286239b89b53bcb05a44e866d9d8c5ff931e5a5"
 ],
 [
  "TGD-49-63-14-aa364d1461bb.bin",
  1842693,
  "4f09b02ce5cad20d8d3a0481ed7a2b0e29742113"
 ],
 [
  "TGD-49-63-15-e59a43a254ee.bin",
  133,
  "a959e19e16d5fca579902f53999a3ce113b47501"
 ],
 [
  "TGD-49-63-16-84b45da90a24.bin",
  5613924,
  "9cd638c1e428ba6f0e97bab7772b757dfa5838a5"
 ],
 [
  "TGD-49-63-17-af01576122e7.bin",
  72,
  "f8ed65d242a3b5b6613e6ef438e86640b9ade40a"
 ],
 [
  "TGD-49-63-18-7cdb56931b91.bin",
  987488,
  "50a05bc38f51ab20394247f19e4fd56a2084a229"
 ],
 [
  "TGD-49-63-19-4d3f447bfa4c.bin",
  4427,
  "00895d352213cc16ceca8b77c4a7352d9d164135"
 ],
 [
  "TGD-49-63-20-fd6ca5ebcf3e.bin",
  571226,
  "a124f90924f4532549dcfe8fa8b2282b576bf6c0"
 ],
 [
  "TGD-49-63-21-572b49eda1db.bin",
  75,
  "d7bd684ddb985509e8565f6058be9844a5af01c2"
 ],
 [
  "TGD-49-63-22-3bb86b37d8da.bin",
  351449,
  "adfbb904f265c8bdc9f13431c90e717c8f36a202"
 ],
 [
  "TGD-49-63-23-881a00caa276.bin",
  77,
  "a3756a3587e7dc7fea5c63a228a9b3b92ce8ea66"
 ],
 [
  "TGD-49-63-24-584aa20646e2.bin",
  855758,
  "505b49db85688ccca0cc9de56e192b4b0dfb83f2"
 ],
 [
  "TGD-49-63-25-5b07bf1c7f9b.bin",
  75,
  "969706a7888ab1b3a1c78e98336fc97aa19c6d37"
 ],
 [
  "TGD-49-63-26-42e28b00ca71.bin",
  701488,
  "dfeb1ba18ee9aa14878c6601ad7d927c791ac2ac"
 ],
 [
  "TGD-49-63-27-38d5c8126753.bin",
  28679,
  "29fcab27be16ed3f9a012c2bf09ed7c4c7d16d95"
 ],
 [
  "TGD-49-63-28-117097ee9e2c.bin",
  265582,
  "dbd74918032fbd68f7db1553f0dc87c297902089"
 ],
 [
  "TGD-49-63-29-4885cec2905d.bin",
  46792,
  "d97d5ce76bbcbeec81c5ee382d2af13a1c46325f"
 ],
 [
  "TGD-49-63-30-c5aa447d362d.bin",
  8000000,
  "f27e05fbe3d63070a87ae73799134d42f2ed9246"
 ],
 [
  "TGD-49-63-31-3a32336aab26.bin",
  4570013,
  "f7904aafbf3960fd09e1d417ef80bc47a4be1ffc"
 ],
 [
  "TGD-49-63-32-a41a2c7d8601.bin",
  54054,
  "99eb95d51b463931a2b2cd6e1e6e1b8776caf6d6"
 ],
 [
  "TGD-49-63-33-f7d3e9f3beb1.bin",
  1971389,
  "b2e5d9682ec458468ed7fdaded7fde8ea0471814"
 ],
 [
  "TGD-49-63-34-1f49fce06005.bin",
  864,
  "7413abf878ca58087999e991448dd8bd28f87ccc"
 ],
 [
  "TGD-49-63-35-7e72aa13fa42.bin",
  449965,
  "0581113cdea72e9a3f094531572e0489216e37fe"
 ],
 [
  "TGD-49-63-36-f937cd3a3bc1.bin",
  237596,
  "f2cf51cbe0655e8fa3315c702d991d267b2907f4"
 ],
 [
  "TGD-49-63-37-4a39cd16f82b.bin",
  893695,
  "995116bc8589b4f6db510aa7550e78ccf9191e9b"
 ],
 [
  "TGD-49-63-38-777182903378.bin",
  3683494,
  "a240703789a2b6a0ac14ac789b8f3baef0eb4f4e"
 ],
 [
  "TGD-49-63-39-8a7cc8cfd5bc.bin",
  61302,
  "eb627ae99cf2691e874ef204e5902d795e05545a"
 ],
 [
  "TGD-62-63-00-9891b92ee7a7.bin",
  31549,
  "ef39777f54fa0f23d13eec9bfb50f4ead0ad64e9"
 ],
 [
  "TGD-62-63-01-117097ee9e2c.bin",
  265582,
  "dbd74918032fbd68f7db1553f0dc87c297902089"
 ],
 [
  "TGD-62-63-02-3149f04d31ca.bin",
  48309,
  "66a13de699e5fd9f962303abf59830cd845465b2"
 ],
 [
  "TGD-62-63-03-f7d3e9f3beb1.bin",
  1971389,
  "b2e5d9682ec458468ed7fdaded7fde8ea0471814"
 ],
 [
  "TGD-62-63-04-b5cb89961d92.bin",
  59251,
  "da262f5392b051e10a1b36117c618fb3f66a834e"
 ],
 [
  "TGD-62-63-05-777182903378.bin",
  3683494,
  "a240703789a2b6a0ac14ac789b8f3baef0eb4f4e"
 ],
 [
  "TGD-62-63-06-a2cea3a0c33c.bin",
  61302,
  "b6c0246b202118fd2f6310f95d50c8d5f0be7bde"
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
        patch = read_parts('TGD-49-63-')
        expected = SEED
    else:
        src = pathlib.Path(sys.argv[1]).read_bytes()
        patch = read_parts('TGD-62-63-')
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
    output = ROOT / 'TGD_0.1.3_A.apk'
    if not output.exists():
        with output.open('xb') as f:
            f.write(buf)
    if hashlib.sha256(output.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('Existing file does not match the release')
    print(f'{DIGEST}  {output.name}')


if __name__ == '__main__':
    restore()

