package network.flop.agent.chain;

import network.flop.agent.crypto.Hashing;
import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.SS58;

import java.math.BigInteger;

/**
 * Storage keys for the FLOP testnet runtime (twox128 prefix + Blake2_128Concat
 * map keys, layouts verified against the live chain metadata 2026-12).
 */
public final class StorageKeys {
    private StorageKeys() {}

    /** twox128(pallet) ‖ twox128(storage) */
    public static byte[] prefix(String pallet, String storage) {
        return Hex.concat(XxHash64.twox128(Hex.utf8(pallet)), XxHash64.twox128(Hex.utf8(storage)));
    }

    /** blake2_128(key) ‖ key (Blake2_128Concat hasher) */
    public static byte[] blake2Concat(byte[] key) {
        return Hex.concat(Hashing.blake2b128(key), key);
    }

    public static byte[] systemAccount(byte[] accountPub32) {
        return Hex.concat(prefix("System", "Account"), blake2Concat(accountPub32));
    }

    public static byte[] computeChannelChannels(byte[] channelId32) {
        return Hex.concat(prefix("ComputeChannel", "Channels"), blake2Concat(channelId32));
    }

    public static byte[] transactionPaymentNextFeeMultiplier() {
        return prefix("TransactionPayment", "NextFeeMultiplier");
    }

    public static byte[] systemEvents() {
        return prefix("System", "Events");
    }

    public static byte[] systemNumber() {
        return prefix("System", "Number");
    }

    public static byte[] systemAccountNonce(byte[] pub32) { return systemAccount(pub32); }

    public static byte[] computeChannelUsedOfferNonces(byte[] minerPub32, BigInteger nonce) {
        byte[] nonceLe = new byte[8];
        for (int i = 0; i < 8; i++) nonceLe[i] = nonce.shiftRight(i * 8).and(BigInteger.valueOf(0xFF)).byteValue();
        return Hex.concat(prefix("ComputeChannel", "UsedOfferNonces"), blake2Concat(minerPub32), blake2Concat(nonceLe));
    }

    public static byte[] modelRegistryModels(byte[] modelHash32) {
        return Hex.concat(prefix("ModelRegistry", "Models"), blake2Concat(modelHash32));
    }

    public static byte[] modelRegistryAllowedDecodePolicies(byte[] modelHash32) {
        return Hex.concat(prefix("ModelRegistry", "AllowedDecodePolicies"), blake2Concat(modelHash32));
    }

    public static byte[] modelRegistryMeasuredRoots(byte[] modelHash32, int precisionCode) {
        byte[] p = new byte[1];
        p[0] = (byte) precisionCode;
        return Hex.concat(prefix("ModelRegistry", "MeasuredRoots"), blake2Concat(modelHash32), blake2Concat(p));
    }

    public static byte[] hwCalibrationBenchmarkBurstCaps(byte[] minerPub32) {
        return Hex.concat(prefix("HwCalibration", "BenchmarkBurstCaps"), blake2Concat(minerPub32));
    }

    public static byte[] computeChannelChannelPricePerGn(byte[] channelId32) {
        return Hex.concat(prefix("ComputeChannel", "ChannelPricePerGn"), blake2Concat(channelId32));
    }

    public static byte[] computeChannelChannelAuthoredOpenedAt(byte[] channelId32) {
        return Hex.concat(prefix("ComputeChannel", "ChannelAuthoredOpenedAt"), blake2Concat(channelId32));
    }

    public static byte[] computeChannelChannelDecodePolicies(byte[] channelId32) {
        return Hex.concat(prefix("ComputeChannel", "ChannelDecodePolicies"), blake2Concat(channelId32));
    }

    public static byte[] computeChannelChannelCalibrationSnapshots(byte[] channelId32) {
        return Hex.concat(prefix("ComputeChannel", "ChannelCalibrationSnapshots"), blake2Concat(channelId32));
    }

    public static byte[] assetsAccount(BigInteger assetId, byte[] accountPub32) {
        byte[] idLe = new byte[16];
        for (int i = 0; i < 16; i++) idLe[i] = assetId.shiftRight(i * 8).and(BigInteger.valueOf(0xFF)).byteValue();
        return Hex.concat(prefix("Assets", "Account"), blake2Concat(idLe), blake2Concat(accountPub32));
    }

    public static byte[] assetsAsset(BigInteger assetId) {
        byte[] idLe = new byte[16];
        for (int i = 0; i < 16; i++) idLe[i] = assetId.shiftRight(i * 8).and(BigInteger.valueOf(0xFF)).byteValue();
        return Hex.concat(prefix("Assets", "Asset"), blake2Concat(idLe));
    }

    public static byte[] assetsMetadata(BigInteger assetId) {
        byte[] idLe = new byte[16];
        for (int i = 0; i < 16; i++) idLe[i] = assetId.shiftRight(i * 8).and(BigInteger.valueOf(0xFF)).byteValue();
        return Hex.concat(prefix("Assets", "Metadata"), blake2Concat(idLe));
    }

    public static byte[] modelRegistryMarketStates(byte[] modelHash32) {
        return Hex.concat(prefix("ModelRegistry", "MarketStates"), blake2Concat(modelHash32));
    }

    public static byte[] validatorsInferenceFeeStatus() {
        return prefix("Validators", "InferenceFeeStatus");
    }

    public static String addressOf(byte[] pub32) { return SS58.encode(pub32); }
}
