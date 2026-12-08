package io.github.kotlinmania.hmac

import io.github.kotlinmania.digest.coreapi.Block
import io.github.kotlinmania.digest.coreapi.BlockSizeUser
import io.github.kotlinmania.digest.digest.Digest
import io.github.kotlinmania.rustlang.core.mem.get
import io.github.kotlinmania.rustlang.core.slice.copyFromSlice
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len

internal fun <D> getDerKey(key: List<UByte>, digestDFn: (List<UByte>) -> Any?): Block<D> where D : Digest, D : BlockSizeUser {
    val derKey: Block<D> = Block.default()
    // The key that HMAC processes must be the same as the block size of the
    // underlying hash function. If the provided key is smaller than that,
    // we just pad it with zeros. If its larger, we hash it and then pad it
    // with zeros.
    if (key.size <= derKey.len()) {
        run { val dstTmp0 = derKey; val srcTmp0 = key; for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
    } else {
        val hash = digestDFn(key)
        // All commonly used hash functions have block size bigger
        // than output hash size, but to be extra rigorous we
        // handle the potential uncommon cases as well.
        // The condition is calcualted at compile time, so this
        // branch gets removed from the final binary.
        if (hash.len() <= derKey.len()) {
            run { val dstTmp1 = derKey; val srcTmp1 = hash; for (idxTmp1 in srcTmp1.indices) dstTmp1[idxTmp1] = srcTmp1[idxTmp1] }
        } else {
            val n = derKey.len()
            derKey.copyFromSlice(hash[0 until n])
        }
    }
    return derKey
}
