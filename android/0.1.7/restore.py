"""Reassemble an existing signed TGD release. No network or signing keys required."""
import gzip
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent
FULL_SIZE = 235024444
DIGEST = '12ef2cb51209952bb83c337038f5b5456290913ba94c7f59950e90f028d53764'
SEED = '818ed415a0fbf03fc49290de550cbe79a66777614fddc4d30fe01dfe148d98eb'
LAST = '9c38dbaa03413fb75e3e47dea2bfc23d367350d0c07a22719c6fae0930801d77'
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
  "TGD-49-67-00-526b.bin",
  7054,
  "72d68da2441b1538f4ff2c0e96852e01f8cc7cd7"
 ],
 [
  "TGD-49-67-01-7243.bin",
  3756723,
  "443a24f672ed2055427c3c2db61bfc0a756a88b1"
 ],
 [
  "TGD-49-67-02-651c.bin",
  516,
  "72c27351c9d9a994147e3cb2608c15abe0fa5d4d"
 ],
 [
  "TGD-49-67-03-cbcc.bin",
  2331882,
  "f3399642346ec74ec59dc55bdad84b8e94a3baa1"
 ],
 [
  "TGD-49-67-04-e247.bin",
  1443502,
  "a3e50577d1d52b10b20c27b604fcdd9b5a7183ad"
 ],
 [
  "TGD-49-67-05-0e5d.bin",
  1020940,
  "187640203e6a0430586e76eac4e3c11f252f08c2"
 ],
 [
  "TGD-49-67-06-407b.bin",
  2079571,
  "40c25fcb1ef6d88f484e3b9904414ab6903840ca"
 ],
 [
  "TGD-49-67-07-d0ef.bin",
  1465925,
  "f92fd5ee7ecbcede6934090e66273ffe60860c25"
 ],
 [
  "TGD-49-67-08-4278.bin",
  4796,
  "7807f61193bd251059d245fe82f6f29ef9ec56de"
 ],
 [
  "TGD-49-67-09-e305.bin",
  1475323,
  "eadd3463c334be60269fc5b01acbffb0c0b87fe9"
 ],
 [
  "TGD-49-67-10-302c.bin",
  52158,
  "34152aa2155c737e93bbee98d2c66e8ed651e1b4"
 ],
 [
  "TGD-49-67-11-165d.bin",
  1842688,
  "89a0d0877b69aecedace0fe8a5a1bdc5518d1b9a"
 ],
 [
  "TGD-49-67-12-e59a.bin",
  133,
  "a959e19e16d5fca579902f53999a3ce113b47501"
 ],
 [
  "TGD-49-67-13-84b4.bin",
  5613924,
  "9cd638c1e428ba6f0e97bab7772b757dfa5838a5"
 ],
 [
  "TGD-49-67-14-36f7.bin",
  3500814,
  "984bf840c33aed831ca83715ebf49ea80a4df15b"
 ],
 [
  "TGD-49-67-15-1786.bin",
  5078477,
  "f7737c88f25c2e7fe96af4a70b1f429510781da6"
 ],
 [
  "TGD-49-67-16-523f.bin",
  114,
  "752662dd2a3e75268b680af7cf01c0973b159b87"
 ],
 [
  "TGD-49-67-17-e754.bin",
  8000000,
  "76e7cde585c5bbaf9e26ce4e9d841b15b020ab26"
 ],
 [
  "TGD-49-67-18-c7de.bin",
  3796577,
  "20761c696056c1256d0662b8f77cffda1fcb39c3"
 ],
 [
  "TGD-49-67-19-b345.bin",
  577936,
  "085989ef1a0cec551183ab0ae826f2b6ef6b1be1"
 ],
 [
  "TGD-49-67-20-6ad4.bin",
  1499433,
  "e90cd8575548a0aff540fd33b87bf29d43e0ed7a"
 ],
 [
  "TGD-49-67-21-8cee.bin",
  5743,
  "1921fb344289d1cb6b0c32fe5d8150e2b26cb36b"
 ],
 [
  "TGD-49-67-22-e234.bin",
  4814932,
  "3a68bd9522bd4ea7b45acde045381a409ece0751"
 ],
 [
  "TGD-49-67-23-f8b3.bin",
  184,
  "9d7c519cbe0fecdf82f30b6b8010d1585bc3629a"
 ],
 [
  "TGD-49-67-24-055b.bin",
  5534579,
  "ca2c6e9e5eb1be8fc4b2f7dd0aed137d366c5e04"
 ],
 [
  "TGD-49-67-25-e6eb.bin",
  40555,
  "0af2b803723760fc8a698c68cc23eca114654020"
 ],
 [
  "TGD-49-67-26-c5aa.bin",
  8000000,
  "f27e05fbe3d63070a87ae73799134d42f2ed9246"
 ],
 [
  "TGD-49-67-27-3a32.bin",
  4570013,
  "f7904aafbf3960fd09e1d417ef80bc47a4be1ffc"
 ],
 [
  "TGD-49-67-28-b8be.bin",
  206913,
  "3581f16409741b660ee3983c5377f222237db31e"
 ],
 [
  "TGD-49-67-29-cb90.bin",
  2038667,
  "409ed2ed6995a4862842b664d0a5913261378486"
 ],
 [
  "TGD-49-67-30-72cc.bin",
  520651,
  "3c4cd742c43d94f28a56da737ab859e545216907"
 ],
 [
  "TGD-49-67-31-30b0.bin",
  3441641,
  "3f856b380724dafc748218d945a82043744547bd"
 ],
 [
  "TGD-49-67-32-075d.bin",
  261467,
  "28a32528fdca7f241367b09be845e093ffcf3d1e"
 ],
 [
  "TGD-49-67-33-b6fe.bin",
  4577189,
  "1dfa8a773bb7d41816492fe3f657bb4c1e87420e"
 ],
 [
  "TGD-49-67-34-d245.bin",
  60705,
  "5940ba3c9332ca345d1329efe075e19ad97da84b"
 ],
 [
  "TGD-66-67-00-2edb.bin",
  296989,
  "312a0b6200413b8220d8dca695efb3ba7a5d9ab4"
 ],
 [
  "TGD-66-67-01-e754.bin",
  8000000,
  "76e7cde585c5bbaf9e26ce4e9d841b15b020ab26"
 ],
 [
  "TGD-66-67-02-c7de.bin",
  3796577,
  "20761c696056c1256d0662b8f77cffda1fcb39c3"
 ],
 [
  "TGD-66-67-03-9842.bin",
  313,
  "e3a640682341a9e1720e2ab4989f097e01eb7dd8"
 ],
 [
  "TGD-66-67-04-f433.bin",
  577552,
  "27aa2b46dc151842cde7878066bbd643b39b66a6"
 ],
 [
  "TGD-66-67-05-a031.bin",
  697,
  "0c8559b9c40535d47b058529bb3416f42051f7a5"
 ],
 [
  "TGD-66-67-06-e234.bin",
  4814932,
  "3a68bd9522bd4ea7b45acde045381a409ece0751"
 ],
 [
  "TGD-66-67-07-396d.bin",
  10282,
  "d0011ac1d8d17a51fb083d3c2557ef6d9b147cd4"
 ],
 [
  "TGD-66-67-08-cb90.bin",
  2038667,
  "409ed2ed6995a4862842b664d0a5913261378486"
 ],
 [
  "TGD-66-67-09-ac9e.bin",
  121263,
  "fcd7d212212f781810994b429acdd97253c986a6"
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
        patch = read_parts('TGD-49-67-')
        expected = SEED
    else:
        src = pathlib.Path(sys.argv[1]).read_bytes()
        patch = read_parts('TGD-66-67-')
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
    output = ROOT / 'TGD_0.1.7_A.apk'
    if not output.exists():
        with output.open('xb') as f:
            f.write(buf)
    if hashlib.sha256(output.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('Existing file does not match the release')
    print(f'{DIGEST}  {output.name}')


if __name__ == '__main__':
    restore()



