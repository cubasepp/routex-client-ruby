# frozen_string_literal: true

module Routex
  module Crypto
    # Pure-Ruby Keccak-f[1600] sponge (FIPS 202) for the SHAKE128/SHAKE256 XOFs
    # ML-KEM needs.
    #
    # OpenSSL 3.0 does ship SHAKE, but Ruby's OpenSSL::Digest has no way to set the
    # XOF output length or to squeeze incrementally, and ML-KEM's SampleNTT reads
    # an unbounded SHAKE128 stream. The fixed-length SHA3-256/512 are taken from
    # OpenSSL (see Crypto.sha3_256 / Crypto.sha3_512); this class is only the XOF.
    class Keccak
      ROUND_CONSTANTS = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
      ].freeze

      M32 = 0xFFFF_FFFF
      ROUND_CONSTANTS_HI = ROUND_CONSTANTS.map { |rc| rc >> 32 }.freeze
      ROUND_CONSTANTS_LO = ROUND_CONSTANTS.map { |rc| rc & M32 }.freeze

      SHAKE_SUFFIX = 0x1F

      def self.shake128 = new(168)
      def self.shake256 = new(136)

      def self.shake128_digest(data, length) = shake128.update(data).squeeze(length)
      def self.shake256_digest(data, length) = shake256.update(data).squeeze(length)

      def initialize(rate)
        @rate = rate
        @hi = Array.new(25, 0)
        @lo = Array.new(25, 0)
        @buffer = "".b
        @squeezing = false
        @output = "".b
      end

      def update(data)
        raise Error, "cannot absorb after squeezing" if @squeezing

        @buffer << data.b
        while @buffer.bytesize >= @rate
          absorb_block(@buffer.byteslice(0, @rate))
          @buffer = @buffer.byteslice(@rate, @buffer.bytesize - @rate)
        end
        self
      end

      def squeeze(length)
        finish unless @squeezing
        while @output.bytesize < length
          @output << state_bytes
          permute
        end
        out = @output.byteslice(0, length)
        @output = @output.byteslice(length, @output.bytesize - length)
        out
      end

      private

      def finish
        block = @buffer + ("\x00" * (@rate - @buffer.bytesize))
        block.setbyte(@buffer.bytesize, block.getbyte(@buffer.bytesize) ^ SHAKE_SUFFIX)
        block.setbyte(@rate - 1, block.getbyte(@rate - 1) ^ 0x80)
        absorb_block(block)
        @buffer = nil
        @squeezing = true
      end

      # Lane i is bytes 8i..8i+7, little-endian: low half first, then high half.
      def absorb_block(block)
        words = block.unpack("V*")
        (words.size / 2).times do |i|
          @lo[i] ^= words[2 * i]
          @hi[i] ^= words[(2 * i) + 1]
        end
        permute
      end

      def state_bytes = @lo.zip(@hi).flatten.pack("V50").byteslice(0, @rate)

      # Keccak-f[1600] with every 64-bit lane held as two 32-bit halves in locals.
      # 64-bit lanes would overflow Ruby's fixnums into bignums, which is several
      # times slower; ML-KEM spends most of its time in here.
      # rubocop:disable Metrics
      def permute
        h0, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24 = @hi
        l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24 = @lo
        ROUND_CONSTANTS_HI.each_with_index do |rc_hi, round|
          ch0 = h0 ^ h5 ^ h10 ^ h15 ^ h20
          cl0 = l0 ^ l5 ^ l10 ^ l15 ^ l20
          ch1 = h1 ^ h6 ^ h11 ^ h16 ^ h21
          cl1 = l1 ^ l6 ^ l11 ^ l16 ^ l21
          ch2 = h2 ^ h7 ^ h12 ^ h17 ^ h22
          cl2 = l2 ^ l7 ^ l12 ^ l17 ^ l22
          ch3 = h3 ^ h8 ^ h13 ^ h18 ^ h23
          cl3 = l3 ^ l8 ^ l13 ^ l18 ^ l23
          ch4 = h4 ^ h9 ^ h14 ^ h19 ^ h24
          cl4 = l4 ^ l9 ^ l14 ^ l19 ^ l24
          dh0 = ch4 ^ (((ch1 << 1) | (cl1 >> 31)) & M32)
          dl0 = cl4 ^ (((cl1 << 1) | (ch1 >> 31)) & M32)
          dh1 = ch0 ^ (((ch2 << 1) | (cl2 >> 31)) & M32)
          dl1 = cl0 ^ (((cl2 << 1) | (ch2 >> 31)) & M32)
          dh2 = ch1 ^ (((ch3 << 1) | (cl3 >> 31)) & M32)
          dl2 = cl1 ^ (((cl3 << 1) | (ch3 >> 31)) & M32)
          dh3 = ch2 ^ (((ch4 << 1) | (cl4 >> 31)) & M32)
          dl3 = cl2 ^ (((cl4 << 1) | (ch4 >> 31)) & M32)
          dh4 = ch3 ^ (((ch0 << 1) | (cl0 >> 31)) & M32)
          dl4 = cl3 ^ (((cl0 << 1) | (ch0 >> 31)) & M32)
          th = h0 ^ dh0
          tl = l0 ^ dl0
          bh0 = th
          bl0 = tl
          th = h1 ^ dh1
          tl = l1 ^ dl1
          bh10 = ((th << 1) | (tl >> 31)) & M32
          bl10 = ((tl << 1) | (th >> 31)) & M32
          th = h2 ^ dh2
          tl = l2 ^ dl2
          bh20 = ((tl << 30) | (th >> 2)) & M32
          bl20 = ((th << 30) | (tl >> 2)) & M32
          th = h3 ^ dh3
          tl = l3 ^ dl3
          bh5 = ((th << 28) | (tl >> 4)) & M32
          bl5 = ((tl << 28) | (th >> 4)) & M32
          th = h4 ^ dh4
          tl = l4 ^ dl4
          bh15 = ((th << 27) | (tl >> 5)) & M32
          bl15 = ((tl << 27) | (th >> 5)) & M32
          th = h5 ^ dh0
          tl = l5 ^ dl0
          bh16 = ((tl << 4) | (th >> 28)) & M32
          bl16 = ((th << 4) | (tl >> 28)) & M32
          th = h6 ^ dh1
          tl = l6 ^ dl1
          bh1 = ((tl << 12) | (th >> 20)) & M32
          bl1 = ((th << 12) | (tl >> 20)) & M32
          th = h7 ^ dh2
          tl = l7 ^ dl2
          bh11 = ((th << 6) | (tl >> 26)) & M32
          bl11 = ((tl << 6) | (th >> 26)) & M32
          th = h8 ^ dh3
          tl = l8 ^ dl3
          bh21 = ((tl << 23) | (th >> 9)) & M32
          bl21 = ((th << 23) | (tl >> 9)) & M32
          th = h9 ^ dh4
          tl = l9 ^ dl4
          bh6 = ((th << 20) | (tl >> 12)) & M32
          bl6 = ((tl << 20) | (th >> 12)) & M32
          th = h10 ^ dh0
          tl = l10 ^ dl0
          bh7 = ((th << 3) | (tl >> 29)) & M32
          bl7 = ((tl << 3) | (th >> 29)) & M32
          th = h11 ^ dh1
          tl = l11 ^ dl1
          bh17 = ((th << 10) | (tl >> 22)) & M32
          bl17 = ((tl << 10) | (th >> 22)) & M32
          th = h12 ^ dh2
          tl = l12 ^ dl2
          bh2 = ((tl << 11) | (th >> 21)) & M32
          bl2 = ((th << 11) | (tl >> 21)) & M32
          th = h13 ^ dh3
          tl = l13 ^ dl3
          bh12 = ((th << 25) | (tl >> 7)) & M32
          bl12 = ((tl << 25) | (th >> 7)) & M32
          th = h14 ^ dh4
          tl = l14 ^ dl4
          bh22 = ((tl << 7) | (th >> 25)) & M32
          bl22 = ((th << 7) | (tl >> 25)) & M32
          th = h15 ^ dh0
          tl = l15 ^ dl0
          bh23 = ((tl << 9) | (th >> 23)) & M32
          bl23 = ((th << 9) | (tl >> 23)) & M32
          th = h16 ^ dh1
          tl = l16 ^ dl1
          bh8 = ((tl << 13) | (th >> 19)) & M32
          bl8 = ((th << 13) | (tl >> 19)) & M32
          th = h17 ^ dh2
          tl = l17 ^ dl2
          bh18 = ((th << 15) | (tl >> 17)) & M32
          bl18 = ((tl << 15) | (th >> 17)) & M32
          th = h18 ^ dh3
          tl = l18 ^ dl3
          bh3 = ((th << 21) | (tl >> 11)) & M32
          bl3 = ((tl << 21) | (th >> 11)) & M32
          th = h19 ^ dh4
          tl = l19 ^ dl4
          bh13 = ((th << 8) | (tl >> 24)) & M32
          bl13 = ((tl << 8) | (th >> 24)) & M32
          th = h20 ^ dh0
          tl = l20 ^ dl0
          bh14 = ((th << 18) | (tl >> 14)) & M32
          bl14 = ((tl << 18) | (th >> 14)) & M32
          th = h21 ^ dh1
          tl = l21 ^ dl1
          bh24 = ((th << 2) | (tl >> 30)) & M32
          bl24 = ((tl << 2) | (th >> 30)) & M32
          th = h22 ^ dh2
          tl = l22 ^ dl2
          bh9 = ((tl << 29) | (th >> 3)) & M32
          bl9 = ((th << 29) | (tl >> 3)) & M32
          th = h23 ^ dh3
          tl = l23 ^ dl3
          bh19 = ((tl << 24) | (th >> 8)) & M32
          bl19 = ((th << 24) | (tl >> 8)) & M32
          th = h24 ^ dh4
          tl = l24 ^ dl4
          bh4 = ((th << 14) | (tl >> 18)) & M32
          bl4 = ((tl << 14) | (th >> 18)) & M32
          h0 = bh0 ^ (~bh1 & bh2)
          l0 = bl0 ^ (~bl1 & bl2)
          h1 = bh1 ^ (~bh2 & bh3)
          l1 = bl1 ^ (~bl2 & bl3)
          h2 = bh2 ^ (~bh3 & bh4)
          l2 = bl2 ^ (~bl3 & bl4)
          h3 = bh3 ^ (~bh4 & bh0)
          l3 = bl3 ^ (~bl4 & bl0)
          h4 = bh4 ^ (~bh0 & bh1)
          l4 = bl4 ^ (~bl0 & bl1)
          h5 = bh5 ^ (~bh6 & bh7)
          l5 = bl5 ^ (~bl6 & bl7)
          h6 = bh6 ^ (~bh7 & bh8)
          l6 = bl6 ^ (~bl7 & bl8)
          h7 = bh7 ^ (~bh8 & bh9)
          l7 = bl7 ^ (~bl8 & bl9)
          h8 = bh8 ^ (~bh9 & bh5)
          l8 = bl8 ^ (~bl9 & bl5)
          h9 = bh9 ^ (~bh5 & bh6)
          l9 = bl9 ^ (~bl5 & bl6)
          h10 = bh10 ^ (~bh11 & bh12)
          l10 = bl10 ^ (~bl11 & bl12)
          h11 = bh11 ^ (~bh12 & bh13)
          l11 = bl11 ^ (~bl12 & bl13)
          h12 = bh12 ^ (~bh13 & bh14)
          l12 = bl12 ^ (~bl13 & bl14)
          h13 = bh13 ^ (~bh14 & bh10)
          l13 = bl13 ^ (~bl14 & bl10)
          h14 = bh14 ^ (~bh10 & bh11)
          l14 = bl14 ^ (~bl10 & bl11)
          h15 = bh15 ^ (~bh16 & bh17)
          l15 = bl15 ^ (~bl16 & bl17)
          h16 = bh16 ^ (~bh17 & bh18)
          l16 = bl16 ^ (~bl17 & bl18)
          h17 = bh17 ^ (~bh18 & bh19)
          l17 = bl17 ^ (~bl18 & bl19)
          h18 = bh18 ^ (~bh19 & bh15)
          l18 = bl18 ^ (~bl19 & bl15)
          h19 = bh19 ^ (~bh15 & bh16)
          l19 = bl19 ^ (~bl15 & bl16)
          h20 = bh20 ^ (~bh21 & bh22)
          l20 = bl20 ^ (~bl21 & bl22)
          h21 = bh21 ^ (~bh22 & bh23)
          l21 = bl21 ^ (~bl22 & bl23)
          h22 = bh22 ^ (~bh23 & bh24)
          l22 = bl22 ^ (~bl23 & bl24)
          h23 = bh23 ^ (~bh24 & bh20)
          l23 = bl23 ^ (~bl24 & bl20)
          h24 = bh24 ^ (~bh20 & bh21)
          l24 = bl24 ^ (~bl20 & bl21)
          h0 ^= rc_hi
          l0 ^= ROUND_CONSTANTS_LO[round]
        end
        @hi = [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24]
        @lo = [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24]
      end
      # rubocop:enable Metrics
    end
  end
end
