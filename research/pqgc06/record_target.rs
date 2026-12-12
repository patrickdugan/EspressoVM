    // Added to the example-local recorder only. Flock's ordinary FS verifier
    // uses an exact u64 target. The trait fallback rounds to leading bits.
    fn verify_pow_below_and_sample_f128(&mut self, nonce:u64, target:u64) -> Option<F128> {
        let value=self.inner.verify_pow_below_and_sample_f128(nonce,target)?;
        // Private tape sentinel. The target is metadata, never absorbed.
        self.ops.push(TranscriptOp::LegacyPow { bits:u32::MAX });
        self.ops.push(TranscriptOp::SqueezeScalar);
        let mut data=nonce.to_le_bytes().to_vec();
        data.extend(target.to_le_bytes());
        self.payloads.push(data);
        self.challenges.push(value);
        Some(value)
    }
