"""Reassemble an existing signed TGD release. No network or signing keys required."""
import gzip
import hashlib
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent
FULL_SIZE = 227500257
DIGEST = '9c38dbaa03413fb75e3e47dea2bfc23d367350d0c07a22719c6fae0930801d77'
SEED = '818ed415a0fbf03fc49290de550cbe79a66777614fddc4d30fe01dfe148d98eb'
LAST = 'd49012125819da4633b04cf39eceaa61e368dd89e925fe95f184d9ce1400cc93'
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
  "TGD-49-66-00-e1a3.bin",
  7037,
  "a29eac4c20031a054579631eca861220266f9c35"
 ],
 [
  "TGD-49-66-01-7243.bin",
  3756723,
  "443a24f672ed2055427c3c2db61bfc0a756a88b1"
 ],
 [
  "TGD-49-66-02-dd9d.bin",
  507,
  "a3e8eeb319e1edae6c4fa59b95f4f2ffb3d28969"
 ],
 [
  "TGD-49-66-03-cbcc.bin",
  2331882,
  "f3399642346ec74ec59dc55bdad84b8e94a3baa1"
 ],
 [
  "TGD-49-66-04-016c.bin",
  1814,
  "3be4e8e6d7b39aca79dd8b3f56d65914018394e2"
 ],
 [
  "TGD-49-66-05-3148.bin",
  1441688,
  "26e5d1eec88033c52aeada502a7101702b06bd42"
 ],
 [
  "TGD-49-66-06-c57d.bin",
  1308,
  "b082bca7a02883014d49c6f3d3319b1d27bd16cb"
 ],
 [
  "TGD-49-66-07-ef45.bin",
  1017427,
  "3e238a3f7e443ca6177acbe860591dd05729331b"
 ],
 [
  "TGD-49-66-08-7420.bin",
  2205,
  "55371126113662a6fb05998e7c72c9e5e08ff7b8"
 ],
 [
  "TGD-49-66-09-407b.bin",
  2079571,
  "40c25fcb1ef6d88f484e3b9904414ab6903840ca"
 ],
 [
  "TGD-49-66-10-d0ef.bin",
  1465925,
  "f92fd5ee7ecbcede6934090e66273ffe60860c25"
 ],
 [
  "TGD-49-66-11-4278.bin",
  4796,
  "7807f61193bd251059d245fe82f6f29ef9ec56de"
 ],
 [
  "TGD-49-66-12-e305.bin",
  1475323,
  "eadd3463c334be60269fc5b01acbffb0c0b87fe9"
 ],
 [
  "TGD-49-66-13-302c.bin",
  52158,
  "34152aa2155c737e93bbee98d2c66e8ed651e1b4"
 ],
 [
  "TGD-49-66-14-165d.bin",
  1842688,
  "89a0d0877b69aecedace0fe8a5a1bdc5518d1b9a"
 ],
 [
  "TGD-49-66-15-e59a.bin",
  133,
  "a959e19e16d5fca579902f53999a3ce113b47501"
 ],
 [
  "TGD-49-66-16-84b4.bin",
  5613924,
  "9cd638c1e428ba6f0e97bab7772b757dfa5838a5"
 ],
 [
  "TGD-49-66-17-af01.bin",
  72,
  "f8ed65d242a3b5b6613e6ef438e86640b9ade40a"
 ],
 [
  "TGD-49-66-18-7cdb.bin",
  987488,
  "50a05bc38f51ab20394247f19e4fd56a2084a229"
 ],
 [
  "TGD-49-66-19-0866.bin",
  2778836,
  "0bc7ddc7ecfacb8ee2b6a5a371184485566fe1cd"
 ],
 [
  "TGD-49-66-20-a30b.bin",
  4812484,
  "c747e1dea6b972cc25ce32acf07468a56bcc6752"
 ],
 [
  "TGD-49-66-21-523f.bin",
  114,
  "752662dd2a3e75268b680af7cf01c0973b159b87"
 ],
 [
  "TGD-49-66-22-581e.bin",
  5184453,
  "2a43a6d9779d8589a5bdb2fb28e8b9e500fc2e79"
 ],
 [
  "TGD-49-66-23-10af.bin",
  354,
  "780575344567240c3eed0ac6f7e7902dcfe3f2d0"
 ],
 [
  "TGD-49-66-24-6ad4.bin",
  1499433,
  "e90cd8575548a0aff540fd33b87bf29d43e0ed7a"
 ],
 [
  "TGD-49-66-25-8cee.bin",
  5743,
  "1921fb344289d1cb6b0c32fe5d8150e2b26cb36b"
 ],
 [
  "TGD-49-66-26-a136.bin",
  4557171,
  "dd8029cdfa4fad2268d8e70ea0abd52465210ee6"
 ],
 [
  "TGD-49-66-27-f8b3.bin",
  184,
  "9d7c519cbe0fecdf82f30b6b8010d1585bc3629a"
 ],
 [
  "TGD-49-66-28-055b.bin",
  5534579,
  "ca2c6e9e5eb1be8fc4b2f7dd0aed137d366c5e04"
 ],
 [
  "TGD-49-66-29-e6eb.bin",
  40555,
  "0af2b803723760fc8a698c68cc23eca114654020"
 ],
 [
  "TGD-49-66-30-c5aa.bin",
  8000000,
  "f27e05fbe3d63070a87ae73799134d42f2ed9246"
 ],
 [
  "TGD-49-66-31-3a32.bin",
  4570013,
  "f7904aafbf3960fd09e1d417ef80bc47a4be1ffc"
 ],
 [
  "TGD-49-66-32-595b.bin",
  205096,
  "9fc3ae01492e336df6d75b633eff3706a7f09ed8"
 ],
 [
  "TGD-49-66-33-f7d3.bin",
  1971389,
  "b2e5d9682ec458468ed7fdaded7fde8ea0471814"
 ],
 [
  "TGD-49-66-34-2bd8.bin",
  520642,
  "2e526837fc0fb7f1344ca4eeae999471ec949b5c"
 ],
 [
  "TGD-49-66-35-30b0.bin",
  3441641,
  "3f856b380724dafc748218d945a82043744547bd"
 ],
 [
  "TGD-49-66-36-e20f.bin",
  258649,
  "690c6a9646445805df67bbf464a0ad4d5939ad21"
 ],
 [
  "TGD-49-66-37-b6fe.bin",
  4577189,
  "1dfa8a773bb7d41816492fe3f657bb4c1e87420e"
 ],
 [
  "TGD-49-66-38-541e.bin",
  60680,
  "df91b3fb34b577af3ffc7f9fa229602130e72693"
 ],
 [
  "TGD-65-66-00-1063.bin",
  36901,
  "99a33d07ee71fde6a3c4ff54a10e4d62d3dc2bb5"
 ],
 [
  "TGD-65-66-01-a30b.bin",
  4812484,
  "c747e1dea6b972cc25ce32acf07468a56bcc6752"
 ],
 [
  "TGD-65-66-02-4c4e.bin",
  114,
  "8e25915ca4ab2e1202f7e433bc82973a22418972"
 ],
 [
  "TGD-65-66-03-581e.bin",
  5184453,
  "2a43a6d9779d8589a5bdb2fb28e8b9e500fc2e79"
 ],
 [
  "TGD-65-66-04-f9fd.bin",
  355,
  "fafca370584a0a731f5ba56f0cc5fe2c06fddc1e"
 ],
 [
  "TGD-65-66-05-6ad4.bin",
  1499433,
  "e90cd8575548a0aff540fd33b87bf29d43e0ed7a"
 ],
 [
  "TGD-65-66-06-a5b0.bin",
  549,
  "fb65485539f61310333eabe28514f14a483bb539"
 ],
 [
  "TGD-65-66-07-a136.bin",
  4557171,
  "dd8029cdfa4fad2268d8e70ea0abd52465210ee6"
 ],
 [
  "TGD-65-66-08-a38f.bin",
  184,
  "4a47794244d921b03f3edfd82fe83f148de06768"
 ],
 [
  "TGD-65-66-09-055b.bin",
  5534579,
  "ca2c6e9e5eb1be8fc4b2f7dd0aed137d366c5e04"
 ],
 [
  "TGD-65-66-10-740a.bin",
  146279,
  "227bbe4fb513d0b077e47ac8c3a7bce64878ef33"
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
        patch = read_parts('TGD-49-66-')
        expected = SEED
    else:
        src = pathlib.Path(sys.argv[1]).read_bytes()
        patch = read_parts('TGD-65-66-')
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
    output = ROOT / 'TGD_0.1.6_A.apk'
    if not output.exists():
        with output.open('xb') as f:
            f.write(buf)
    if hashlib.sha256(output.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('Existing file does not match the release')
    print(f'{DIGEST}  {output.name}')


if __name__ == '__main__':
    restore()



