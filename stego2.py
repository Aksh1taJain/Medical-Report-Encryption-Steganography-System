import streamlit as st
from typing import List
import struct
import wave

import numpy as np
from PIL import Image
import io

# ===============================================================
# Utility Functions
# ===============================================================

def bytes_to_bits(b: bytes) -> List[int]:
    bits = []
    for byte in b:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits

def bits_to_bytes(bits: List[int]) -> bytes:
    assert len(bits) % 8 == 0, "Bits length must be multiple of 8"
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i+8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)

def bits_to_int(bits: List[int]) -> int:
    v = 0
    for b in bits:
        v = (v << 1) | b
    return v

# ===============================================================
# RC4-like Encryption
# ===============================================================

class RC4Simple:
    def __init__(self, key: bytes):
        self.S = list(range(256))
        self.key = key
        self._ksa()
        self.i = 0
        self.j = 0

    def _ksa(self):
        j = 0
        keylen = len(self.key)
        for i in range(256):
            j = (j + self.S[i] + self.key[i % keylen]) & 0xFF
            self.S[i], self.S[j] = self.S[j], self.S[i]

    def keystream_byte(self):
        self.i = (self.i + 1) & 0xFF
        self.j = (self.j + self.S[self.i]) & 0xFF
        self.S[self.i], self.S[self.j] = self.S[self.j], self.S[self.i]
        return self.S[(self.S[self.i] + self.S[self.j]) & 0xFF]

    def process(self, data: bytes) -> bytes:
        out = bytearray()
        for b in data:
            out.append(b ^ self.keystream_byte())
        return bytes(out)

# ===============================================================
# Text Steganography
# ===============================================================

XOR_CONST = 170

def text_xor_encode(message: str, use_rc4=False, key=None) -> bytes:
    raw = message.encode("utf-8")
    xored = bytes([b ^ XOR_CONST for b in raw])
    if use_rc4 and key:
        cipher = RC4Simple(key)
        xored = cipher.process(xored)
    return xored

def text_xor_decode(payload: bytes, use_rc4=False, key=None) -> str:
    data = payload
    if use_rc4 and key:
        cipher = RC4Simple(key)
        data = cipher.process(payload)
    raw = bytes([b ^ XOR_CONST for b in data])
    return raw.decode("utf-8", errors="ignore")

def embed_text_in_text_cover(cover: str, secret: str, use_xor=False, key=None) -> str:
    payload = text_xor_encode(secret, use_rc4=use_xor, key=key)
    bits = bytes_to_bits(payload)
    lines = cover.splitlines()
    if len(lines) < len(bits):
        raise ValueError("Not enough lines in cover text.")
    out_lines = []
    for i, line in enumerate(lines):
        if i < len(bits):
            out_lines.append(line + ("  " if bits[i] else " "))
        else:
            out_lines.append(line)
    return "\n".join(out_lines)

def extract_text_from_text_cover(stego_cover: str, use_xor=False, key=None) -> str:
    bits = []
    for line in stego_cover.splitlines():
        if line.endswith("  "):
            bits.append(1)
        elif line.endswith(" "):
            bits.append(0)
        else:
            break
    bits = bits[: (len(bits) // 8) * 8]
    payload = bits_to_bytes(bits)
    return text_xor_decode(payload, use_rc4=use_xor, key=key)


# ===============================================================
# FIXED IMAGE LSB STEGANOGRAPHY (CORRECT)
# ===============================================================

def embed_in_image_lsb(cover_image, secret: bytes, bits_per_channel=1):
    img = Image.open(cover_image).convert("RGB")
    arr = np.array(img, dtype=np.uint8)

    h, w, _ = arr.shape

    header = struct.pack(">I", len(secret))
    data = header + secret
    bits = bytes_to_bits(data)

    capacity = h * w * 3 * bits_per_channel
    if len(bits) > capacity:
        raise ValueError("Payload too large for cover image.")

    bit_idx = 0
    for i in range(h):
        for j in range(w):
            for ch in range(3):
                for b in range(bits_per_channel):
                    if bit_idx >= len(bits):
                        return Image.fromarray(arr)

                    arr[i, j, ch] &= ~(1 << b)
                    arr[i, j, ch] |= (bits[bit_idx] << b)

                    bit_idx += 1

    return Image.fromarray(arr)


def extract_from_image_lsb(stego_image, bits_per_channel=1) -> bytes:
    img = Image.open(stego_image).convert("RGB")
    arr = np.array(img, dtype=np.uint8)

    h, w, _ = arr.shape
    bits = []

    for i in range(h):
        for j in range(w):
            for ch in range(3):
                for b in range(bits_per_channel):
                    bits.append((arr[i, j, ch] >> b) & 1)

    payload_len = bits_to_int(bits[:32])
    total_bits = payload_len * 8
    payload_bits = bits[32:32 + total_bits]

    return bits_to_bytes(payload_bits)

# ===============================================================
# WAV LSB STEGANOGRAPHY (unchanged)
# ===============================================================

def embed_in_wav_lsb(cover_wav, secret: bytes, bits_per_sample=1):
    with wave.open(cover_wav, "rb") as wf:
        params = wf.getparams()
        nch, sw, fr, nf, _, _ = params
        raw = wf.readframes(nf)
    fmt = "<" + ("h" if sw == 2 else "B") * (nch * nf)
    samples = list(struct.unpack(fmt, raw))

    header = struct.pack(">I", len(secret))
    bits = bytes_to_bits(header + secret)
    if len(bits) > len(samples) * bits_per_sample:
        raise ValueError("Payload too large for WAV file.")

    bit_idx = 0
    for i in range(len(samples)):
        if bit_idx >= len(bits):
            break
        val = samples[i]
        for b in range(bits_per_sample):
            if bit_idx >= len(bits):
                break
            val = (val & (~(1 << b))) | (bits[bit_idx] << b)
            bit_idx += 1
        samples[i] = val

    packed = struct.pack(fmt, *samples)
    out_bytes = io.BytesIO()
    with wave.open(out_bytes, "wb") as wf:
        wf.setparams(params)
        wf.writeframes(packed)
    out_bytes.seek(0)
    return out_bytes


def extract_from_wav_lsb(stego_wav, bits_per_sample=1) -> bytes:
    with wave.open(stego_wav, "rb") as wf:
        params = wf.getparams()
        nch, sw, fr, nf, _, _ = params
        raw = wf.readframes(nf)
    fmt = "<" + ("h" if sw == 2 else "B") * (nch * nf)
    samples = list(struct.unpack(fmt, raw))

    bits = []
    for s in samples:
        for b in range(bits_per_sample):
            bits.append((s >> b) & 1)

    payload_len = bits_to_int(bits[:32])
    total_bits = payload_len * 8
    payload_bits = bits[32:32 + total_bits]

    return bits_to_bytes(payload_bits)

# ===============================================================
# STREAMLIT UI
# ===============================================================

st.title("Medical Report Steganography")
st.write("Embed or extract secret medical reports in text, image, or WAV files.")

tab1, tab2, tab3 = st.tabs(["Text Stego", "Image Stego", "WAV Stego"])

# ---------------- TEXT STEGO ----------------
with tab1:
    st.subheader("Text-in-Text Steganography")
    cover_text = st.text_area("Cover Text", height=200)
    secret_text = st.text_area("Secret Message")
    use_xor = st.checkbox("Use RC4-like Encryption", value=False)
    rc4_key = st.text_input("RC4 Key (if encryption enabled)", type="password") if use_xor else None

    if st.button("Embed Secret in Text"):
        try:
            stego_text = embed_text_in_text_cover(
                cover_text, secret_text,
                use_xor=use_xor,
                key=rc4_key.encode() if rc4_key else None
            )
            st.download_button("Download Stego Text", stego_text, "stego_text.txt")
            st.success("Secret embedded successfully!")
        except Exception as e:
            st.error(str(e))

    st.write("---")
    stego_text_input = st.text_area("Paste Stego Text to Extract", height=200)
    if st.button("Extract Secret from Text"):
        try:
            extracted = extract_text_from_text_cover(
                stego_text_input,
                use_xor=use_xor,
                key=rc4_key.encode() if rc4_key else None
            )
            st.text_area("Extracted Secret", extracted, height=150)
        except Exception as e:
            st.error(str(e))

# ---------------- IMAGE STEGO ----------------
with tab2:
    st.subheader("Image LSB Steganography (Fixed & Stable)")
    cover_img = st.file_uploader("Upload Cover Image (PNG/JPG)", type=["png","jpg","jpeg"])
    secret_img_text = st.text_area("Secret Message for Image", "")
    bits_per_channel = st.slider("Bits per Channel", 1, 2, 1)

    if cover_img and st.button("Embed Secret in Image"):
        try:
            out_img = embed_in_image_lsb(
                cover_img,
                secret_img_text.encode(),
                bits_per_channel=bits_per_channel
            )
            buf = io.BytesIO()
            out_img.save(buf, format="PNG")
            buf.seek(0)
            st.download_button("Download Stego Image", buf, "stego_image.png")
            st.success("Secret embedded in image successfully!")
        except Exception as e:
            st.error(str(e))

    st.write("---")
    stego_img_file = st.file_uploader("Upload Stego Image to Extract", type=["png","jpg","jpeg"])
    bits_per_channel_extract = st.slider("Bits per Channel for Extraction", 1, 2, 1, key="extract_img_bpc")

    if stego_img_file and st.button("Extract Secret from Image"):
        try:
            extracted_bytes = extract_from_image_lsb(
                stego_img_file,
                bits_per_channel_extract
            )
            st.text_area("Extracted Secret", extracted_bytes.decode(errors="ignore"), height=150)
        except Exception as e:
            st.error(str(e))

# ---------------- WAV STEGO ----------------
with tab3:
    st.subheader("WAV LSB Steganography")
    cover_wav = st.file_uploader("Upload Cover WAV", type=["wav"])
    secret_wav_text = st.text_area("Secret Message for WAV", "")
    bits_per_sample = st.slider("Bits per Sample", 1, 2, 1, key="wav_bps")

    if cover_wav and st.button("Embed Secret in WAV"):
        try:
            out_wav_bytes = embed_in_wav_lsb(
                cover_wav,
                secret_wav_text.encode(),
                bits_per_sample=bits_per_sample
            )
            st.download_button("Download Stego WAV", out_wav_bytes, "stego_audio.wav")
            st.success("Secret embedded successfully!")
        except Exception as e:
            st.error(str(e))

    st.write("---")
    stego_wav_file = st.file_uploader("Upload Stego WAV to Extract", type=["wav"])
    bits_per_sample_extract = st.slider("Bits per Sample for Extraction", 1, 2, 1, key="wav_extract_bps")

    if stego_wav_file and st.button("Extract Secret from WAV"):
        try:
            extracted_bytes = extract_from_wav_lsb(
                stego_wav_file,
                bits_per_sample_extract
            )
            st.text_area("Extracted Secret", extracted_bytes.decode(errors="ignore"), height=150)
        except Exception as e:
            st.error(str(e))
