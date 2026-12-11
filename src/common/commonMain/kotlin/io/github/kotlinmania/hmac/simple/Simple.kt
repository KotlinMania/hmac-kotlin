// port-lint: source simple.rs
package io.github.kotlinmania.hmac.simple

import io.github.kotlinmania.digest.FixedOutput
import io.github.kotlinmania.digest.FixedOutputReset
import io.github.kotlinmania.digest.KeyInit
import io.github.kotlinmania.digest.MacMarker
import io.github.kotlinmania.digest.Output
import io.github.kotlinmania.digest.OutputSizeUser
import io.github.kotlinmania.digest.Reset
import io.github.kotlinmania.digest.Update
import io.github.kotlinmania.digest.cryptocommon.Block
import io.github.kotlinmania.digest.cryptocommon.BlockSizeUser
import io.github.kotlinmania.digest.cryptocommon.InvalidLength
import io.github.kotlinmania.digest.cryptocommon.Key
import io.github.kotlinmania.digest.cryptocommon.KeySizeUser
import io.github.kotlinmania.digest.digest.Digest
import io.github.kotlinmania.digest.digest.finalize
import io.github.kotlinmania.digest.digest.finalizeReset
import io.github.kotlinmania.digest.digest.reset
import io.github.kotlinmania.digest.digest.update
import io.github.kotlinmania.digest.update
import io.github.kotlinmania.hmac.IPAD
import io.github.kotlinmania.hmac.OPAD
import io.github.kotlinmania.hmac.getDerKey
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.fmt.Error
import io.github.kotlinmania.rustlang.core.fmt.Formatter
import io.github.kotlinmania.rustlang.core.fmt.builders.debugStructNew
import io.github.kotlinmania.rustlang.core.result.Result

/**
 * Simplified HMAC instance able to operate over hash functions
 * which do not expose block-level API and hash functions which
 * process blocks lazily (e.g. BLAKE2).
 */
public open class SimpleHmac<D> internal constructor(
    public var digest: D,
    opadKeyCtorArg: Block<D>,
    ipadKeyCtorArg: Block<D>,
) : KeySizeUser,
    MacMarker,
    KeyInit,
    Update,
    OutputSizeUser,
    FixedOutput where D : Digest, D : BlockSizeUser {
    public var opadKey: Block<D> = opadKeyCtorArg
        internal set

    public var ipadKey: Block<D> = ipadKeyCtorArg
        internal set

    public open fun clone(): SimpleHmac<D> = SimpleHmac(digest, opadKey, ipadKey)

    public override fun update(data: List<UByte>) {
        this.digest.update(data)
    }

    public open fun finalizeInto(out: Output<SimpleHmac<D>>, newDFn: () -> D) {
        val h = newDFn()
        h.update(this.opadKey)
        h.update(this.digest.finalize())
        h.finalizeInto(out, newDFn)
    }

    public open fun fmt(f: Formatter): Result<Unit, Error> =
        run {
            debugStructNew(f, "SimpleHmac")
                .field("digest", this.digest)
                .field("..", "..")
                .finish()
            Result.Ok<Unit, Error>(Unit)
        }

    public companion object {
        public operator fun <D> invoke(
            digest: D,
            opadKey: Block<D>,
            ipadKey: Block<D>,
        ): SimpleHmac<D> where D : Digest, D : BlockSizeUser = SimpleHmac<D>(
            digest = digest,
            opadKeyCtorArg = opadKey,
            ipadKeyCtorArg = ipadKey,
        )

        public fun <D> new(key: Key<SimpleHmac<D>>, digestDFn: (List<UByte>) -> Any?, newDFn: () -> D): SimpleHmac<D> where D : Digest, D : BlockSizeUser = SimpleHmac.newFromSlice(key.asSlice(), digestDFn, newDFn).unwrap()

        public fun <D> newFromSlice(key: List<UByte>, digestDFn: (List<UByte>) -> Any?, newDFn: () -> D): Result<SimpleHmac<D>, InvalidLength> where D : Digest, D : BlockSizeUser {
            val derKey = getDerKey<D>(key, digestDFn)
            var ipadKey = derKey.clone()
            for (idx in ipadKey.indices) {
                ipadKey[idx] = ipadKey[idx] xor IPAD
            }
            var digest = newDFn()
            digest.update(ipadKey)
            var opadKey = derKey
            for (idx1 in opadKey.indices) {
                opadKey[idx1] = opadKey[idx1] xor OPAD
            }
            return Result.Ok<SimpleHmac<D>, InvalidLength>(SimpleHmac(digest = digest, opadKey = opadKey, ipadKey = ipadKey))
        }
    }
}

public fun <D> SimpleHmac<D>.reset() where D : Digest, D : BlockSizeUser, D : Reset {
    this.digest.reset()
    this.digest.update(this.ipadKey)
}

public fun <D> SimpleHmac<D>.finalizeIntoReset(out: Output<SimpleHmac<D>>, newDFn: () -> D) where D : Digest, D : BlockSizeUser, D : FixedOutputReset {
    val h = newDFn()
    h.update(this.opadKey)
    h.update(this.digest.finalizeReset())
    this.digest.update(this.ipadKey)
    Digest.finalizeInto(h, out)
}
