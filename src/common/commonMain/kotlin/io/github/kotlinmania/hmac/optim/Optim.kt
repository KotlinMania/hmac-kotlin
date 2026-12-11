// port-lint: source optim.rs
package io.github.kotlinmania.hmac.optim

import io.github.kotlinmania.digest.InvalidLength
import io.github.kotlinmania.digest.KeyInit
import io.github.kotlinmania.digest.MacMarker
import io.github.kotlinmania.digest.Output
import io.github.kotlinmania.digest.Reset
import io.github.kotlinmania.digest.blockbuffer.Eager
import io.github.kotlinmania.digest.coreapi.AlgorithmName
import io.github.kotlinmania.digest.coreapi.Block
import io.github.kotlinmania.digest.coreapi.BlockSizeUser
import io.github.kotlinmania.digest.coreapi.Buffer
import io.github.kotlinmania.digest.coreapi.BufferKindUser
import io.github.kotlinmania.digest.coreapi.CoreProxy
import io.github.kotlinmania.digest.coreapi.CoreWrapper
import io.github.kotlinmania.digest.coreapi.FixedOutputCore
import io.github.kotlinmania.digest.coreapi.OutputSizeUser
import io.github.kotlinmania.digest.coreapi.UpdateCore
import io.github.kotlinmania.digest.cryptocommon.Key
import io.github.kotlinmania.digest.cryptocommon.KeySizeUser
import io.github.kotlinmania.digest.digest.HashMarker
import io.github.kotlinmania.digest.genericarray.typenum.IsLess
import io.github.kotlinmania.digest.genericarray.typenum.Le
import io.github.kotlinmania.digest.genericarray.typenum.NonZero
import io.github.kotlinmania.digest.genericarray.typenum.U256
import io.github.kotlinmania.hmac.IPAD
import io.github.kotlinmania.hmac.OPAD
import io.github.kotlinmania.hmac.getDerKey
import io.github.kotlinmania.hmac.simple.reset
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.fmt.Error
import io.github.kotlinmania.rustlang.core.fmt.Formatter
import io.github.kotlinmania.rustlang.core.fmt.fmt
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.raw.fromRef

public typealias BufferKind = Eager

public typealias KeySize = BlockSize

/**
 * Generic HMAC instance.
 */
public typealias Hmac<D> = CoreWrapper<HmacCore<D>>

/**
 * Generic core HMAC instance, which operates over blocks.
 */
public open class HmacCore<D>(
    public var digest: Core,
    public var opadDigest: Core,
    public var ipadDigest: Core,
) : MacMarker,
    BufferKindUser,
    KeySizeUser,
    BlockSizeUser,
    OutputSizeUser,
    KeyInit,
    UpdateCore,
    FixedOutputCore,
    Reset where D : CoreProxy {
    public open fun clone(): HmacCore<D> = HmacCore(digest = this.digest.clone(), opadDigest = this.opadDigest.clone(), ipadDigest = this.ipadDigest.clone())

    public open fun updateBlocks(blocks: List<Block<HmacCore<D>>>) {
        this.digest.updateBlocks(blocks)
    }

    public open fun finalizeFixedCore(buffer: Buffer<HmacCore<D>>, out: Output<HmacCore<D>>) {
        val hash = Output.default()
        this.digest.finalizeFixedCore(buffer, hash)
        // finalizeFixedCore should reset the buffer as well, but
        // to be extra safe we reset it explicitly again.
        buffer.reset()
        val h = this.opadDigest.clone()
        buffer.digestBlocks(hash, { b -> h.updateBlocks(b) })
        h.finalizeFixedCore(buffer, out)
    }

    public open fun reset() {
        this.digest = this.ipadDigest.clone()
    }

    public companion object {
        public fun <D> new(key: Key<HmacCore<D>>, defaultCoreFn: () -> Core, cloneCoreFn: (Core) -> Core = { it }): HmacCore<D> where D : CoreProxy = HmacCore.newFromSlice(key.asSlice(), defaultCoreFn, cloneCoreFn).unwrap()

        public fun <D> newFromSlice(key: List<UByte>, defaultCoreFn: () -> Core, cloneCoreFn: (Core) -> Core = { it }): Result<HmacCore<D>, InvalidLength> where D : CoreProxy {
            val buf = getDerKey<CoreWrapper<Core>>(key, { wArg0 -> CoreWrapper.digest(wArg0) })
            for (idx in buf.indices) {
                buf[idx] = buf[idx] xor IPAD
            }
            var digest = D.Core.default()
            digest.updateBlocks(fromRef(buf))
            for (idx1 in buf.indices) {
                buf[idx1] = buf[idx1] xor (IPAD xor OPAD)
            }
            var opadDigest = D.Core.default()
            opadDigest.updateBlocks(fromRef(buf))
            return Result.Ok<HmacCore<D>, InvalidLength>(HmacCore(ipadDigest = digest.clone(), opadDigest = opadDigest, digest = digest))
        }
    }
}

public fun <D> algorithmNameWriteAlgNameHmacCoreD(f: Formatter, writeAlgNameCoreFn: (Formatter) -> Any?): Result<Unit, Error> where D : CoreProxy {
    f.writeStr("Hmac<")
    when (val tryResult = writeAlgNameCoreFn(f)) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue())
    }
    return run {
        f.writeStr(">")
        Result.Ok<Unit, Error>(Unit)
    }
}

public fun <D> HmacCore<D>.fmt(f: Formatter, writeAlgNameCoreFn: (Formatter) -> Any?): Result<Unit, Error> where D : CoreProxy {
    f.writeStr("HmacCore<")
    when (val tryResult = writeAlgNameCoreFn(f)) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue())
    }
    return run {
        f.writeStr("> { ... }")
        Result.Ok<Unit, Error>(Unit)
    }
}
