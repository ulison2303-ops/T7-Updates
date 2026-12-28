"""Reassemble an existing signed TGD release. No network or signing keys required."""
import gzip
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent
FULL_SIZE = 184441728
DIGEST = '97d40cda410eeee26182e6b52383c9979e48880ea851170700ca90e7a895c567'
SEED = '818ed415a0fbf03fc49290de550cbe79a66777614fddc4d30fe01dfe148d98eb'
LAST = '3aa3eb07a11b4d633b98a9e1fe8a67d8d4f973b3be7830396607014d9435e9f7'
PARTS = [
 [
  "TGD-49-57-00-923918cf3abd.bin",
  12000000,
  "52e19c8d4716a94b324755ba4c28b72e2bbe9c40"
 ],
 [
  "TGD-49-57-01-627b6f80908f.bin",
  8590116,
  "7a33d5c3037692fb8cc4808b13fb3d57f682e472"
 ],
 [
  "TGD-56-57-00-5a94a771cc22.bin",
  8317965,
  "f8bb5b24df931f87b5360f9b2badddb795d0b9b3"
 ],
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
        patch = read_parts('TGD-49-57-')
        expected = SEED
    else:
        src = pathlib.Path(sys.argv[1]).read_bytes()
        patch = read_parts('TGD-56-57-')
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
    output = ROOT / 'TGD_0.0.13_A.apk'
    if not output.exists():
        with output.open('xb') as f:
            f.write(buf)
    if hashlib.sha256(output.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('Existing file does not match the release')
    print(f'{DIGEST}  {output.name}')


if __name__ == '__main__':
    restore()
