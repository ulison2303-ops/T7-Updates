"""Reassemble an existing signed TGD release. No network or signing keys required."""
import gzip
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent
FULL_SIZE = 201939524
DIGEST = 'd8287ac91fa4d200f37cfa797258e2c5137137dc0b997ad6a7632b43ef2edd59'
SEED = '818ed415a0fbf03fc49290de550cbe79a66777614fddc4d30fe01dfe148d98eb'
LAST = 'a263bdf1fc0cc5d00a16d578124e49ac263bc464e44a2ba43d968a6f50428d85'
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
  "TGD-49-61-00-785119d4e4e9.bin",
  7048,
  "dbe0c8051918215b7efce0841451a1a787c35c48"
 ],
 [
  "TGD-49-61-01-72432eba4e29.bin",
  3756723,
  "443a24f672ed2055427c3c2db61bfc0a756a88b1"
 ],
 [
  "TGD-49-61-02-eba96678203d.bin",
  515,
  "b396fa25f1bc6c8e14c0e5d6df84fb9fde577e70"
 ],
 [
  "TGD-49-61-03-cbccfd56efcf.bin",
  2331882,
  "f3399642346ec74ec59dc55bdad84b8e94a3baa1"
 ],
 [
  "TGD-49-61-04-06c7079cfbef.bin",
  2177,
  "9bcf8bfe43c4f0129f0f30e66bc33a2c99e7acf2"
 ],
 [
  "TGD-49-61-05-3148c3da336e.bin",
  1441688,
  "26e5d1eec88033c52aeada502a7101702b06bd42"
 ],
 [
  "TGD-49-61-06-c57ddb0e641f.bin",
  1308,
  "b082bca7a02883014d49c6f3d3319b1d27bd16cb"
 ],
 [
  "TGD-49-61-07-ef459f418fbe.bin",
  1017427,
  "3e238a3f7e443ca6177acbe860591dd05729331b"
 ],
 [
  "TGD-49-61-08-07aea3d95b32.bin",
  2572,
  "57f9c4727891f9745836aa3a1960569b5916b7c3"
 ],
 [
  "TGD-49-61-09-407ba7358542.bin",
  2079571,
  "40c25fcb1ef6d88f484e3b9904414ab6903840ca"
 ],
 [
  "TGD-49-61-10-d0ef295bfc0b.bin",
  1465925,
  "f92fd5ee7ecbcede6934090e66273ffe60860c25"
 ],
 [
  "TGD-49-61-11-4278a79bc9a7.bin",
  4796,
  "7807f61193bd251059d245fe82f6f29ef9ec56de"
 ],
 [
  "TGD-49-61-12-e305dddd803b.bin",
  1475323,
  "eadd3463c334be60269fc5b01acbffb0c0b87fe9"
 ],
 [
  "TGD-49-61-13-fa08d48ba783.bin",
  52182,
  "8286239b89b53bcb05a44e866d9d8c5ff931e5a5"
 ],
 [
  "TGD-49-61-14-aa364d1461bb.bin",
  1842693,
  "4f09b02ce5cad20d8d3a0481ed7a2b0e29742113"
 ],
 [
  "TGD-49-61-15-e59a43a254ee.bin",
  133,
  "a959e19e16d5fca579902f53999a3ce113b47501"
 ],
 [
  "TGD-49-61-16-84b45da90a24.bin",
  5613924,
  "9cd638c1e428ba6f0e97bab7772b757dfa5838a5"
 ],
 [
  "TGD-49-61-17-af01576122e7.bin",
  72,
  "f8ed65d242a3b5b6613e6ef438e86640b9ade40a"
 ],
 [
  "TGD-49-61-18-7cdb56931b91.bin",
  987488,
  "50a05bc38f51ab20394247f19e4fd56a2084a229"
 ],
 [
  "TGD-49-61-19-4d3f447bfa4c.bin",
  4427,
  "00895d352213cc16ceca8b77c4a7352d9d164135"
 ],
 [
  "TGD-49-61-20-fd6ca5ebcf3e.bin",
  571226,
  "a124f90924f4532549dcfe8fa8b2282b576bf6c0"
 ],
 [
  "TGD-49-61-21-572b49eda1db.bin",
  75,
  "d7bd684ddb985509e8565f6058be9844a5af01c2"
 ],
 [
  "TGD-49-61-22-3bb86b37d8da.bin",
  351449,
  "adfbb904f265c8bdc9f13431c90e717c8f36a202"
 ],
 [
  "TGD-49-61-23-881a00caa276.bin",
  77,
  "a3756a3587e7dc7fea5c63a228a9b3b92ce8ea66"
 ],
 [
  "TGD-49-61-24-584aa20646e2.bin",
  855758,
  "505b49db85688ccca0cc9de56e192b4b0dfb83f2"
 ],
 [
  "TGD-49-61-25-5b07bf1c7f9b.bin",
  75,
  "969706a7888ab1b3a1c78e98336fc97aa19c6d37"
 ],
 [
  "TGD-49-61-26-42e28b00ca71.bin",
  701488,
  "dfeb1ba18ee9aa14878c6601ad7d927c791ac2ac"
 ],
 [
  "TGD-49-61-27-38d5c8126753.bin",
  28679,
  "29fcab27be16ed3f9a012c2bf09ed7c4c7d16d95"
 ],
 [
  "TGD-49-61-28-a23c51fae2ee.bin",
  265013,
  "12e5e4ec83ec485cccfe85ab9a5c7502d03cfb23"
 ],
 [
  "TGD-49-61-29-ea549b04b4be.bin",
  32379,
  "128b1a4a0d721505002620904cd4f69c57db6e53"
 ],
 [
  "TGD-49-61-30-c5aa447d362d.bin",
  8000000,
  "f27e05fbe3d63070a87ae73799134d42f2ed9246"
 ],
 [
  "TGD-49-61-31-3a32336aab26.bin",
  4570013,
  "f7904aafbf3960fd09e1d417ef80bc47a4be1ffc"
 ],
 [
  "TGD-49-61-32-fed4fbdfe185.bin",
  50251,
  "03e325a8b1fafa7e963271295cd55ef9471cafbc"
 ],
 [
  "TGD-49-61-33-b40f7faaa0e1.bin",
  1686065,
  "8ee70d9ca98d84d5dafef2551f7e652ff42f4777"
 ],
 [
  "TGD-49-61-34-a326ed27e20c.bin",
  733166,
  "928375286c9d0d2665ec2d099df07cf6a1da065d"
 ],
 [
  "TGD-59-61-00-8728e2964340.bin",
  37621,
  "bee9b3e69a044783360aaad89f657a8511c928f3"
 ],
 [
  "TGD-59-61-01-a23c51fae2ee.bin",
  265013,
  "12e5e4ec83ec485cccfe85ab9a5c7502d03cfb23"
 ],
 [
  "TGD-59-61-02-4112cb2ecac3.bin",
  27241,
  "d9a5dd66106c0b510273221f4adcd78dbf171e4c"
 ],
 [
  "TGD-59-61-03-c5aa447d362d.bin",
  8000000,
  "f27e05fbe3d63070a87ae73799134d42f2ed9246"
 ],
 [
  "TGD-59-61-04-3a32336aab26.bin",
  4570013,
  "f7904aafbf3960fd09e1d417ef80bc47a4be1ffc"
 ],
 [
  "TGD-59-61-05-bba0f6df74bc.bin",
  16211,
  "1b18eb1c94688bc73cf871da997fdeab79c1ffba"
 ],
 [
  "TGD-59-61-06-b40f7faaa0e1.bin",
  1686065,
  "8ee70d9ca98d84d5dafef2551f7e652ff42f4777"
 ],
 [
  "TGD-59-61-07-7dcdbd54b2fc.bin",
  115195,
  "5db334ba119d2749d8a66135542f12d6551bc753"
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
        patch = read_parts('TGD-49-61-')
        expected = SEED
    else:
        src = pathlib.Path(sys.argv[1]).read_bytes()
        patch = read_parts('TGD-59-61-')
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
    output = ROOT / 'TGD_0.1.1_A.apk'
    if not output.exists():
        with output.open('xb') as f:
            f.write(buf)
    if hashlib.sha256(output.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('Existing file does not match the release')
    print(f'{DIGEST}  {output.name}')


if __name__ == '__main__':
    restore()
