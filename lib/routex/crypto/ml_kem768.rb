# frozen_string_literal: true

require "openssl"
require "securerandom"
require_relative "keccak"

module Routex
  module Crypto
    # ML-KEM-768 (FIPS 203) in pure Ruby. Algorithm numbers refer to FIPS 203.
    #
    # OpenSSL gained ML-KEM in 3.5; the 3.0 line this gem supports has none, so it
    # is implemented here, ported from routex-client-lua's ml_kem_768.lua and
    # pinned against the NIST ACVP, C2SP CCTV and RustCrypto vectors in
    # test/ml_kem768_test.rb.
    #
    # Ruby integers do not leak through timing the way C code would be audited for,
    # and this implementation makes no constant-time claims beyond what the Lua
    # client makes: the implicit-rejection select in #decapsulate avoids branching
    # on the comparison, nothing more.
    module MlKem768
      N = 256
      Q = 3329
      K = 3
      DU = 10
      DV = 4

      POLY_SIZE = 384
      SEED_SIZE = 64
      ENCAPSULATION_KEY_SIZE = (POLY_SIZE * K) + 32
      DECAPSULATION_KEY_SIZE = (2 * POLY_SIZE * K) + 96
      CIPHERTEXT_SIZE = 32 * ((DU * K) + DV)
      SHARED_SECRET_SIZE = 32

      # 128^-1 mod q, the scaling factor of the inverse NTT.
      N_INV = 3303

      class Error < Routex::Error; end

      bit_rev7 = ->(i) { (0...7).reduce(0) { |r, b| (r << 1) | ((i >> b) & 1) } }
      # ZETAS[i] = 17^BitRev7(i), GAMMAS[i] = 17^(2 BitRev7(i) + 1), both mod q
      ZETAS = Array.new(128) { |i| 17.pow(bit_rev7.call(i), Q) }.freeze
      GAMMAS = Array.new(128) { |i| 17.pow((2 * bit_rev7.call(i)) + 1, Q) }.freeze

      module_function

      def valid_encapsulation_key?(ek)
        return false unless ek.is_a?(String) && ek.bytesize == ENCAPSULATION_KEY_SIZE

        K.times.all? do |i|
          offset = POLY_SIZE * i
          byte_encode(byte_decode(ek, 12, offset), 12) == ek.byteslice(offset, POLY_SIZE)
        end
      end

      # ML-KEM.KeyGen_internal from a 64-byte seed `d || z`.
      # Returns [encapsulation_key, decapsulation_key].
      def key_pair_from_seed(seed)
        raise Error, "ML-KEM seed must be #{SEED_SIZE} bytes" unless seed.bytesize == SEED_SIZE

        seed = seed.b
        ek, dk_pke = kpke_key_gen(seed.byteslice(0, 32))
        [ek, dk_pke + ek + sha3_256(ek) + seed.byteslice(32, 32)]
      end

      # ML-KEM.Encaps_internal with explicit randomness `m`.
      # Returns [ciphertext, shared_secret].
      def encapsulate(ek, m = SecureRandom.random_bytes(32))
        raise Error, "Invalid ML-KEM encapsulation key" unless valid_encapsulation_key?(ek)
        raise Error, "ML-KEM randomness must be 32 bytes" unless m.bytesize == 32

        g = sha3_512(m.b + sha3_256(ek))
        [kpke_encrypt(ek.b, m.b, g.byteslice(32, 32)), g.byteslice(0, 32)]
      end

      # ML-KEM.Decaps_internal plus the input checks of FIPS 203, section 7.3. A
      # ciphertext that does not decrypt correctly yields a pseudorandom shared
      # secret (implicit rejection), never an error.
      def decapsulate(dk, c)
        raise Error, "Invalid ML-KEM ciphertext" unless c.bytesize == CIPHERTEXT_SIZE
        raise Error, "Invalid ML-KEM decapsulation key" unless dk.bytesize == DECAPSULATION_KEY_SIZE

        dk = dk.b
        c = c.b
        dk_pke = dk.byteslice(0, POLY_SIZE * K)
        ek_pke = dk.byteslice(POLY_SIZE * K, ENCAPSULATION_KEY_SIZE)
        h = dk.byteslice(DECAPSULATION_KEY_SIZE - 64, 32)
        z = dk.byteslice(DECAPSULATION_KEY_SIZE - 32, 32)
        raise Error, "Invalid ML-KEM decapsulation key" unless sha3_256(ek_pke) == h

        m_prime = kpke_decrypt(dk_pke, c)
        g = sha3_512(m_prime + h)
        k_prime = g.byteslice(0, 32)
        k_bar = Keccak.shake256_digest(z + c, 32)
        c_prime = kpke_encrypt(ek_pke, m_prime, g.byteslice(32, 32))

        diff = 0
        c.each_byte.with_index { |byte, i| diff |= byte ^ c_prime.getbyte(i) }
        # 0xFF when the ciphertexts differ, 0x00 when they match
        mask = ((diff | -diff) >> 8) & 0xFF
        out = Array.new(SHARED_SECRET_SIZE) do |i|
          a = k_prime.getbyte(i)
          a ^ ((a ^ k_bar.getbyte(i)) & mask)
        end
        out.pack("C*")
      end

      # -- K-PKE ---------------------------------------------------------------

      # Algorithm 13
      def kpke_key_gen(d)
        g = sha3_512(d + K.chr)
        rho = g.byteslice(0, 32)
        sigma = g.byteslice(32, 32)
        a = sample_matrix(rho)
        s = Array.new(K) { |i| ntt(sample_poly_cbd(prf(sigma, i))) }
        e = Array.new(K) { |i| ntt(sample_poly_cbd(prf(sigma, K + i))) }
        ek = Array.new(K) { |i| byte_encode(poly_add(inner_product(a[i], s), e[i]), 12) }.join
        dk = s.map { |poly| byte_encode(poly, 12) }.join
        [ek + rho, dk]
      end

      # Algorithm 14
      def kpke_encrypt(ek_pke, m, r)
        t_hat = Array.new(K) { |i| byte_decode(ek_pke, 12, POLY_SIZE * i) }
        a = sample_matrix(ek_pke.byteslice(POLY_SIZE * K, 32))
        y = Array.new(K) { |i| ntt(sample_poly_cbd(prf(r, i))) }
        e1 = Array.new(K) { |i| sample_poly_cbd(prf(r, K + i)) }
        e2 = sample_poly_cbd(prf(r, 2 * K))

        c = Array.new(K) do |i|
          u = ntt_inverse(inner_product(Array.new(K) { |j| a[j][i] }, y))
          byte_encode(compress(poly_add(u, e1[i]), DU), DU)
        end
        mu = decompress(byte_decode(m, 1, 0), 1)
        v = ntt_inverse(inner_product(t_hat, y))
        c << byte_encode(compress(poly_add(poly_add(v, e2), mu), DV), DV)
        c.join
      end

      # Algorithm 15
      def kpke_decrypt(dk_pke, c)
        s_hat = Array.new(K) { |i| byte_decode(dk_pke, 12, POLY_SIZE * i) }
        u = Array.new(K) { |i| ntt(decompress(byte_decode(c, DU, 32 * DU * i), DU)) }
        v = decompress(byte_decode(c, DV, 32 * DU * K), DV)
        w = ntt_inverse(inner_product(s_hat, u))
        byte_encode(compress(poly_sub(v, w), 1), 1)
      end

      # -- Polynomial arithmetic -------------------------------------------------

      # Algorithm 9 (returns a new polynomial)
      def ntt(f)
        f = f.dup
        k = 1
        len = 128
        while len >= 2
          0.step(N - 1, 2 * len) do |start|
            zeta = ZETAS[k]
            k += 1
            start.upto(start + len - 1) do |j|
              t = (zeta * f[j + len]) % Q
              f[j + len] = (f[j] - t) % Q
              f[j] = (f[j] + t) % Q
            end
          end
          len >>= 1
        end
        f
      end

      # Algorithm 10 (returns a new polynomial)
      def ntt_inverse(f)
        f = f.dup
        k = 127
        len = 2
        while len <= 128
          0.step(N - 1, 2 * len) do |start|
            zeta = ZETAS[k]
            k -= 1
            start.upto(start + len - 1) do |j|
              t = f[j]
              f[j] = (t + f[j + len]) % Q
              f[j + len] = (zeta * (f[j + len] - t)) % Q
            end
          end
          len <<= 1
        end
        f.map! { |x| (x * N_INV) % Q }
      end

      # Algorithms 11 and 12
      def multiply_ntts(f, g)
        h = Array.new(N)
        128.times do |i|
          a0 = f[2 * i]
          a1 = f[(2 * i) + 1]
          b0 = g[2 * i]
          b1 = g[(2 * i) + 1]
          h[2 * i] = ((a0 * b0) + ((a1 * b1) % Q * GAMMAS[i])) % Q
          h[(2 * i) + 1] = ((a0 * b1) + (a1 * b0)) % Q
        end
        h
      end

      def poly_add(f, g) = Array.new(N) { |i| (f[i] + g[i]) % Q }
      def poly_sub(f, g) = Array.new(N) { |i| (f[i] - g[i]) % Q }

      def inner_product(f, g)
        (1...K).reduce(multiply_ntts(f[0], g[0])) { |h, i| poly_add(h, multiply_ntts(f[i], g[i])) }
      end

      # -- Encoding ----------------------------------------------------------------

      # Algorithm 5
      def byte_encode(f, d)
        out = []
        acc = 0
        bits = 0
        f.each do |coefficient|
          acc |= coefficient << bits
          bits += d
          while bits >= 8
            out << (acc & 0xFF)
            acc >>= 8
            bits -= 8
          end
        end
        out.pack("C*")
      end

      # Algorithm 6, decoding the polynomial that starts `offset` bytes in
      def byte_decode(bytes, d, offset)
        mask = (1 << d) - 1
        acc = 0
        bits = 0
        pos = offset
        f = Array.new(N) do
          while bits < d
            acc |= bytes.getbyte(pos) << bits
            pos += 1
            bits += 8
          end
          value = acc & mask
          acc >>= d
          bits -= d
          value
        end
        d == 12 ? f.map! { |x| x % Q } : f
      end

      # round(x * 2^d / q) mod 2^d
      def compress(f, d)
        mask = (1 << d) - 1
        f.map { |x| (((x << d) + (Q / 2)) / Q) & mask }
      end

      # round(y * q / 2^d)
      def decompress(f, d)
        f.map { |y| ((y * Q) + (1 << (d - 1))) >> d }
      end

      # -- Sampling ------------------------------------------------------------------

      # Algorithm 7, rejection-sampling from SHAKE128(seed)
      def sample_ntt(seed)
        xof = Keccak.shake128.update(seed)
        a = []
        while a.size < N
          # The SHAKE128 rate (168) is a multiple of three bytes
          block = xof.squeeze(168)
          0.step(165, 3) do |pos|
            c0 = block.getbyte(pos)
            c1 = block.getbyte(pos + 1)
            c2 = block.getbyte(pos + 2)
            d1 = c0 | ((c1 & 0x0F) << 8)
            d2 = (c1 >> 4) | (c2 << 4)
            a << d1 if d1 < Q
            a << d2 if d2 < Q && a.size < N
            break if a.size == N
          end
        end
        a
      end

      # Algorithm 8 for eta = 2
      def sample_poly_cbd(bytes)
        f = Array.new(N)
        bytes.each_byte.with_index do |b, i|
          2.times do |half|
            nibble = b >> (4 * half)
            v = (nibble & 1) + ((nibble >> 1) & 1) - ((nibble >> 2) & 1) - ((nibble >> 3) & 1)
            f[(2 * i) + half] = v % Q
          end
        end
        f
      end

      # PRF for eta = 2
      def prf(seed, nonce) = Keccak.shake256_digest(seed + nonce.chr, 128)

      # A[i][j] = SampleNTT(rho || j || i)
      def sample_matrix(rho)
        Array.new(K) { |i| Array.new(K) { |j| sample_ntt(rho + j.chr + i.chr) } }
      end

      def sha3_256(data) = OpenSSL::Digest.digest("SHA3-256", data)
      def sha3_512(data) = OpenSSL::Digest.digest("SHA3-512", data)
    end
  end
end
