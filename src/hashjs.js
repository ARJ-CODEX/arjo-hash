'use strict';
/* Pure-JS SHA-3 (Keccak-f1600) and BLAKE2b/BLAKE2s.
   Why: Electron's crypto (BoringSSL) supports MD5/SHA-1/SHA-2 only —
   SHA3 and BLAKE2 throw "Digest method not supported" in the packaged
   app even though plain Node accepts them. These incremental
   implementations keep the same streaming contract as crypto.Hash:
   update(chunk) any number of times, digestHex() once at the end.
   64-bit lanes are held as 32-bit pairs (BigInt lanes measured ~10x
   slower); the Keccak permutation is unrolled into locals.
   Correctness is pinned by known-answer vectors and by cross-checking
   against Node/OpenSSL with random chunk splits in the test suite. */

/* ---- Keccak-f1600 (unrolled, 32-bit lane pairs) ---- */
const RC_LO=[0x1,0x8082,0x808a,0x80008000,0x808b,0x80000001,0x80008081,0x8009,0x8a,0x88,0x80008009,0x8000000a,0x8000808b,0x8b,0x8089,0x8003,0x8002,0x80,0x800a,0x8000000a,0x80008081,0x8080,0x80000001,0x80008008];
const RC_HI=[0,0,0x80000000,0x80000000,0,0,0x80000000,0x80000000,0,0,0,0,0,0x80000000,0x80000000,0x80000000,0x80000000,0x80000000,0,0x80000000,0x80000000,0x80000000,0,0x80000000];
function keccakF(s){
let a0l=s[0],a0h=s[1];
let a1l=s[2],a1h=s[3];
let a2l=s[4],a2h=s[5];
let a3l=s[6],a3h=s[7];
let a4l=s[8],a4h=s[9];
let a5l=s[10],a5h=s[11];
let a6l=s[12],a6h=s[13];
let a7l=s[14],a7h=s[15];
let a8l=s[16],a8h=s[17];
let a9l=s[18],a9h=s[19];
let a10l=s[20],a10h=s[21];
let a11l=s[22],a11h=s[23];
let a12l=s[24],a12h=s[25];
let a13l=s[26],a13h=s[27];
let a14l=s[28],a14h=s[29];
let a15l=s[30],a15h=s[31];
let a16l=s[32],a16h=s[33];
let a17l=s[34],a17h=s[35];
let a18l=s[36],a18h=s[37];
let a19l=s[38],a19h=s[39];
let a20l=s[40],a20h=s[41];
let a21l=s[42],a21h=s[43];
let a22l=s[44],a22h=s[45];
let a23l=s[46],a23h=s[47];
let a24l=s[48],a24h=s[49];
for(let round=0;round<24;round++){
let c0l=a0l^a5l^a10l^a15l^a20l,c0h=a0h^a5h^a10h^a15h^a20h;
let c1l=a1l^a6l^a11l^a16l^a21l,c1h=a1h^a6h^a11h^a16h^a21h;
let c2l=a2l^a7l^a12l^a17l^a22l,c2h=a2h^a7h^a12h^a17h^a22h;
let c3l=a3l^a8l^a13l^a18l^a23l,c3h=a3h^a8h^a13h^a18h^a23h;
let c4l=a4l^a9l^a14l^a19l^a24l,c4h=a4h^a9h^a14h^a19h^a24h;
let d0l=c4l^((c1l<<1)|(c1h>>>31)),d0h=c4h^((c1h<<1)|(c1l>>>31));
let d1l=c0l^((c2l<<1)|(c2h>>>31)),d1h=c0h^((c2h<<1)|(c2l>>>31));
let d2l=c1l^((c3l<<1)|(c3h>>>31)),d2h=c1h^((c3h<<1)|(c3l>>>31));
let d3l=c2l^((c4l<<1)|(c4h>>>31)),d3h=c2h^((c4h<<1)|(c4l>>>31));
let d4l=c3l^((c0l<<1)|(c0h>>>31)),d4h=c3h^((c0h<<1)|(c0l>>>31));
a0l^=d0l;a0h^=d0h;
a1l^=d1l;a1h^=d1h;
a2l^=d2l;a2h^=d2h;
a3l^=d3l;a3h^=d3h;
a4l^=d4l;a4h^=d4h;
a5l^=d0l;a5h^=d0h;
a6l^=d1l;a6h^=d1h;
a7l^=d2l;a7h^=d2h;
a8l^=d3l;a8h^=d3h;
a9l^=d4l;a9h^=d4h;
a10l^=d0l;a10h^=d0h;
a11l^=d1l;a11h^=d1h;
a12l^=d2l;a12h^=d2h;
a13l^=d3l;a13h^=d3h;
a14l^=d4l;a14h^=d4h;
a15l^=d0l;a15h^=d0h;
a16l^=d1l;a16h^=d1h;
a17l^=d2l;a17h^=d2h;
a18l^=d3l;a18h^=d3h;
a19l^=d4l;a19h^=d4h;
a20l^=d0l;a20h^=d0h;
a21l^=d1l;a21h^=d1h;
a22l^=d2l;a22h^=d2h;
a23l^=d3l;a23h^=d3h;
a24l^=d4l;a24h^=d4h;
let b0l=a0l,b0h=a0h;
let b10l=((a1l<<1)|(a1h>>>31)),b10h=((a1h<<1)|(a1l>>>31));
let b20l=((a2h<<30)|(a2l>>>2)),b20h=((a2l<<30)|(a2h>>>2));
let b5l=((a3l<<28)|(a3h>>>4)),b5h=((a3h<<28)|(a3l>>>4));
let b15l=((a4l<<27)|(a4h>>>5)),b15h=((a4h<<27)|(a4l>>>5));
let b16l=((a5h<<4)|(a5l>>>28)),b16h=((a5l<<4)|(a5h>>>28));
let b1l=((a6h<<12)|(a6l>>>20)),b1h=((a6l<<12)|(a6h>>>20));
let b11l=((a7l<<6)|(a7h>>>26)),b11h=((a7h<<6)|(a7l>>>26));
let b21l=((a8h<<23)|(a8l>>>9)),b21h=((a8l<<23)|(a8h>>>9));
let b6l=((a9l<<20)|(a9h>>>12)),b6h=((a9h<<20)|(a9l>>>12));
let b7l=((a10l<<3)|(a10h>>>29)),b7h=((a10h<<3)|(a10l>>>29));
let b17l=((a11l<<10)|(a11h>>>22)),b17h=((a11h<<10)|(a11l>>>22));
let b2l=((a12h<<11)|(a12l>>>21)),b2h=((a12l<<11)|(a12h>>>21));
let b12l=((a13l<<25)|(a13h>>>7)),b12h=((a13h<<25)|(a13l>>>7));
let b22l=((a14h<<7)|(a14l>>>25)),b22h=((a14l<<7)|(a14h>>>25));
let b23l=((a15h<<9)|(a15l>>>23)),b23h=((a15l<<9)|(a15h>>>23));
let b8l=((a16h<<13)|(a16l>>>19)),b8h=((a16l<<13)|(a16h>>>19));
let b18l=((a17l<<15)|(a17h>>>17)),b18h=((a17h<<15)|(a17l>>>17));
let b3l=((a18l<<21)|(a18h>>>11)),b3h=((a18h<<21)|(a18l>>>11));
let b13l=((a19l<<8)|(a19h>>>24)),b13h=((a19h<<8)|(a19l>>>24));
let b14l=((a20l<<18)|(a20h>>>14)),b14h=((a20h<<18)|(a20l>>>14));
let b24l=((a21l<<2)|(a21h>>>30)),b24h=((a21h<<2)|(a21l>>>30));
let b9l=((a22h<<29)|(a22l>>>3)),b9h=((a22l<<29)|(a22h>>>3));
let b19l=((a23h<<24)|(a23l>>>8)),b19h=((a23l<<24)|(a23h>>>8));
let b4l=((a24l<<14)|(a24h>>>18)),b4h=((a24h<<14)|(a24l>>>18));
a0l=b0l^((~b1l)&b2l);a0h=b0h^((~b1h)&b2h);
a5l=b5l^((~b6l)&b7l);a5h=b5h^((~b6h)&b7h);
a10l=b10l^((~b11l)&b12l);a10h=b10h^((~b11h)&b12h);
a15l=b15l^((~b16l)&b17l);a15h=b15h^((~b16h)&b17h);
a20l=b20l^((~b21l)&b22l);a20h=b20h^((~b21h)&b22h);
a1l=b1l^((~b2l)&b3l);a1h=b1h^((~b2h)&b3h);
a6l=b6l^((~b7l)&b8l);a6h=b6h^((~b7h)&b8h);
a11l=b11l^((~b12l)&b13l);a11h=b11h^((~b12h)&b13h);
a16l=b16l^((~b17l)&b18l);a16h=b16h^((~b17h)&b18h);
a21l=b21l^((~b22l)&b23l);a21h=b21h^((~b22h)&b23h);
a2l=b2l^((~b3l)&b4l);a2h=b2h^((~b3h)&b4h);
a7l=b7l^((~b8l)&b9l);a7h=b7h^((~b8h)&b9h);
a12l=b12l^((~b13l)&b14l);a12h=b12h^((~b13h)&b14h);
a17l=b17l^((~b18l)&b19l);a17h=b17h^((~b18h)&b19h);
a22l=b22l^((~b23l)&b24l);a22h=b22h^((~b23h)&b24h);
a3l=b3l^((~b4l)&b0l);a3h=b3h^((~b4h)&b0h);
a8l=b8l^((~b9l)&b5l);a8h=b8h^((~b9h)&b5h);
a13l=b13l^((~b14l)&b10l);a13h=b13h^((~b14h)&b10h);
a18l=b18l^((~b19l)&b15l);a18h=b18h^((~b19h)&b15h);
a23l=b23l^((~b24l)&b20l);a23h=b23h^((~b24h)&b20h);
a4l=b4l^((~b0l)&b1l);a4h=b4h^((~b0h)&b1h);
a9l=b9l^((~b5l)&b6l);a9h=b9h^((~b5h)&b6h);
a14l=b14l^((~b10l)&b11l);a14h=b14h^((~b10h)&b11h);
a19l=b19l^((~b15l)&b16l);a19h=b19h^((~b15h)&b16h);
a24l=b24l^((~b20l)&b21l);a24h=b24h^((~b20h)&b21h);
a0l^=RC_LO[round];a0h^=RC_HI[round];
}
s[0]=a0l;s[1]=a0h;
s[2]=a1l;s[3]=a1h;
s[4]=a2l;s[5]=a2h;
s[6]=a3l;s[7]=a3h;
s[8]=a4l;s[9]=a4h;
s[10]=a5l;s[11]=a5h;
s[12]=a6l;s[13]=a6h;
s[14]=a7l;s[15]=a7h;
s[16]=a8l;s[17]=a8h;
s[18]=a9l;s[19]=a9h;
s[20]=a10l;s[21]=a10h;
s[22]=a11l;s[23]=a11h;
s[24]=a12l;s[25]=a12h;
s[26]=a13l;s[27]=a13h;
s[28]=a14l;s[29]=a14h;
s[30]=a15l;s[31]=a15h;
s[32]=a16l;s[33]=a16h;
s[34]=a17l;s[35]=a17h;
s[36]=a18l;s[37]=a18h;
s[38]=a19l;s[39]=a19h;
s[40]=a20l;s[41]=a20h;
s[42]=a21l;s[43]=a21h;
s[44]=a22l;s[45]=a22h;
s[46]=a23l;s[47]=a23h;
s[48]=a24l;s[49]=a24h;
}


class Sha3 {
  constructor(bits) {
    this.outLen = bits / 8;
    this.rate = 200 - 2 * this.outLen; // bytes; always a multiple of 8 here
    this.s = new Uint32Array(50);
    this.buf = Buffer.alloc(0);
    this.done = false;
  }
  absorb(block) {
    const lanes = this.rate / 8;
    for (let i = 0; i < lanes; i++) {
      this.s[i * 2] ^= block.readUInt32LE(i * 8);
      this.s[i * 2 + 1] ^= block.readUInt32LE(i * 8 + 4);
    }
    keccakF(this.s);
  }
  update(chunk) {
    if (this.done) throw new Error('Hash already finalized.');
    let data = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    while (data.length >= this.rate) {
      this.absorb(data.subarray(0, this.rate));
      data = data.subarray(this.rate);
    }
    this.buf = Buffer.from(data);
    return this;
  }
  digestHex() {
    if (this.done) throw new Error('Hash already finalized.');
    this.done = true;
    const block = Buffer.alloc(this.rate);
    this.buf.copy(block);
    block[this.buf.length] ^= 0x06; // SHA-3 domain separation
    block[this.rate - 1] ^= 0x80;   // pad10*1 final bit
    this.absorb(block);
    const out = Buffer.alloc(this.outLen);
    for (let i = 0; i < this.outLen; i += 4) {
      const lane = (i / 8) | 0;
      out.writeUInt32LE((i % 8 < 4 ? this.s[lane * 2] : this.s[lane * 2 + 1]) >>> 0, i);
    }
    return out.toString('hex');
  }
}

/* ---- BLAKE2 ---- */
const SIGMA=[[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],[11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],[9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],[12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],[6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3]];
const IV_LO=[0xf3bcc908,0x84caa73b,0xfe94f82b,0x5f1d36f1,0xade682d1,0x2b3e6c1f,0xfb41bd6b,0x137e2179];
const IV_HI=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
class Blake2b{
  constructor(outLen=64){this.outLen=outLen;this.hl=IV_LO.slice();this.hh=IV_HI.slice();
    this.hl[0]=(this.hl[0]^0x01010000^outLen)>>>0;this.buf=Buffer.alloc(0);this.count=0;this.done=false;}
  compress(block,bytes,isLast){
    const ml=new Uint32Array(16),mh=new Uint32Array(16);
    for(let i=0;i<16;i++){ml[i]=block.readUInt32LE(i*8);mh[i]=block.readUInt32LE(i*8+4);}
    const vl=new Uint32Array(16),vh=new Uint32Array(16);
    for(let i=0;i<8;i++){vl[i]=this.hl[i];vh[i]=this.hh[i];vl[i+8]=IV_LO[i];vh[i+8]=IV_HI[i];}
    vl[12]^=bytes>>>0; vh[12]^=Math.floor(bytes/4294967296);
    if(isLast){vl[14]=~vl[14];vh[14]=~vh[14];}
    const g=(a,b,c,d,x,y)=>{
      let s=vl[a]+vl[b]+ml[x]; vl[a]=s>>>0; vh[a]=(vh[a]+vh[b]+mh[x]+Math.floor(s/4294967296))>>>0;
      let xl=vl[d]^vl[a],xh=vh[d]^vh[a]; vl[d]=xh;vh[d]=xl; // rotr32
      s=vl[c]+vl[d]; vl[c]=s>>>0; vh[c]=(vh[c]+vh[d]+Math.floor(s/4294967296))>>>0;
      xl=vl[b]^vl[c];xh=vh[b]^vh[c]; vl[b]=((xl>>>24)|(xh<<8))>>>0; vh[b]=((xh>>>24)|(xl<<8))>>>0;
      s=vl[a]+vl[b]+ml[y]; vl[a]=s>>>0; vh[a]=(vh[a]+vh[b]+mh[y]+Math.floor(s/4294967296))>>>0;
      xl=vl[d]^vl[a];xh=vh[d]^vh[a]; vl[d]=((xl>>>16)|(xh<<16))>>>0; vh[d]=((xh>>>16)|(xl<<16))>>>0;
      s=vl[c]+vl[d]; vl[c]=s>>>0; vh[c]=(vh[c]+vh[d]+Math.floor(s/4294967296))>>>0;
      xl=vl[b]^vl[c];xh=vh[b]^vh[c]; vl[b]=((xl<<1)|(xh>>>31))>>>0; vh[b]=((xh<<1)|(xl>>>31))>>>0; // rotr63=rotl1
    };
    for(let r=0;r<12;r++){const s=SIGMA[r];
      g(0,4,8,12,s[0],s[1]);g(1,5,9,13,s[2],s[3]);g(2,6,10,14,s[4],s[5]);g(3,7,11,15,s[6],s[7]);
      g(0,5,10,15,s[8],s[9]);g(1,6,11,12,s[10],s[11]);g(2,7,8,13,s[12],s[13]);g(3,4,9,14,s[14],s[15]);}
    for(let i=0;i<8;i++){this.hl[i]=(this.hl[i]^vl[i]^vl[i+8])>>>0;this.hh[i]=(this.hh[i]^vh[i]^vh[i+8])>>>0;}
  }
  update(chunk){if(this.done)throw new Error('Hash already finalized.');let d=this.buf.length?Buffer.concat([this.buf,chunk]):chunk;
    while(d.length>128){this.count+=128;this.compress(d.subarray(0,128),this.count,false);d=d.subarray(128);}
    this.buf=Buffer.from(d);return this;}
  digestHex(){if(this.done)throw new Error('Hash already finalized.');this.done=true;const b=Buffer.alloc(128);this.buf.copy(b);this.count+=this.buf.length;
    this.compress(b,this.count,true);const out=Buffer.alloc(64);
    for(let i=0;i<8;i++){out.writeUInt32LE(this.hl[i],i*8);out.writeUInt32LE(this.hh[i],i*8+4);}
    return out.subarray(0,this.outLen).toString('hex');}
}

const BLAKE2S_IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

function rotr32(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }

class Blake2s {
  constructor(outLen = 32) {
    this.outLen = outLen;
    this.h = BLAKE2S_IV.slice();
    this.h[0] = (this.h[0] ^ 0x01010000 ^ outLen) >>> 0;
    this.buf = Buffer.alloc(0);
    this.count = 0; // bytes compressed so far (excluding buffered tail)
    this.done = false;
  }
  compress(block, bytesSoFar, isLast) {
    const m = new Array(16);
    for (let i = 0; i < 16; i++) m[i] = block.readUInt32LE(i * 4);
    const v = this.h.concat(BLAKE2S_IV);
    v[12] = (v[12] ^ (bytesSoFar >>> 0)) >>> 0;
    v[13] = (v[13] ^ Math.floor(bytesSoFar / 4294967296)) >>> 0;
    if (isLast) v[14] = (~v[14]) >>> 0;
    const g = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) >>> 0; v[d] = rotr32(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) >>> 0;     v[b] = rotr32(v[b] ^ v[c], 12);
      v[a] = (v[a] + v[b] + y) >>> 0; v[d] = rotr32(v[d] ^ v[a], 8);
      v[c] = (v[c] + v[d]) >>> 0;     v[b] = rotr32(v[b] ^ v[c], 7);
    };
    for (let round = 0; round < 10; round++) {
      const s = SIGMA[round];
      g(0, 4, 8, 12, m[s[0]], m[s[1]]);
      g(1, 5, 9, 13, m[s[2]], m[s[3]]);
      g(2, 6, 10, 14, m[s[4]], m[s[5]]);
      g(3, 7, 11, 15, m[s[6]], m[s[7]]);
      g(0, 5, 10, 15, m[s[8]], m[s[9]]);
      g(1, 6, 11, 12, m[s[10]], m[s[11]]);
      g(2, 7, 8, 13, m[s[12]], m[s[13]]);
      g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) this.h[i] = (this.h[i] ^ v[i] ^ v[i + 8]) >>> 0;
  }
  update(chunk) {
    if (this.done) throw new Error('Hash already finalized.');
    let data = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    while (data.length > 64) {
      this.count += 64;
      this.compress(data.subarray(0, 64), this.count, false);
      data = data.subarray(64);
    }
    this.buf = Buffer.from(data);
    return this;
  }
  digestHex() {
    if (this.done) throw new Error('Hash already finalized.');
    this.done = true;
    const block = Buffer.alloc(64);
    this.buf.copy(block);
    this.count += this.buf.length;
    this.compress(block, this.count, true);
    const out = Buffer.alloc(32);
    for (let i = 0; i < 8; i++) out.writeUInt32LE(this.h[i], i * 4);
    return out.subarray(0, this.outLen).toString('hex');
  }
}


/* Factory: returns an incremental hasher for ids BoringSSL cannot do,
   or null for ids the native crypto module handles. */
function createJsHasher(id) {
  switch (id) {
    case 'sha3-224': return new Sha3(224);
    case 'sha3-256': return new Sha3(256);
    case 'sha3-384': return new Sha3(384);
    case 'sha3-512': return new Sha3(512);
    case 'blake2s256': return new Blake2s(32);
    case 'blake2b512': return new Blake2b(64);
    default: return null;
  }
}

/* HMAC block sizes (bytes) per algorithm, for the manual HMAC used with
   the JS hashers. */
const HMAC_BLOCK_SIZE = {
  md5: 64, sha1: 64, sha224: 64, sha256: 64, sha384: 128, sha512: 128,
  'sha3-224': 144, 'sha3-256': 136, 'sha3-384': 104, 'sha3-512': 72,
  blake2s256: 64, blake2b512: 128,
};

module.exports = { Sha3, Blake2b, Blake2s, createJsHasher, HMAC_BLOCK_SIZE };
