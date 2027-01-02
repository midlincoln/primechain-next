// Java calling the phone core through JNI, end to end. Whatever this proves, a phone does too:
// the same library, the same signatures, the same answers.
import com.primechain.wallet.PcNext;

import java.util.Arrays;

public final class Check {
    static int checks = 0;
    static int failures = 0;

    static void check(boolean ok, String what) {
        ++checks;
        if (!ok) {
            ++failures;
            System.out.println("  FAIL: " + what);
        }
    }

    public static void main(String[] args) {
        System.loadLibrary("pcnext");
        System.out.println("jni check");

        // Must track PCNEXT_ABI_VERSION in pcnext_mobile.h. Version 2 added planPayment and
        // signPayment; an app built against an older core should refuse to run rather than guess.
        check(PcNext.abiVersion() == 2, "the ABI version is 2");
        check(PcNext.build() != null && !PcNext.build().isEmpty(), "the build is named");

        // A wallet made through JNI.
        byte[] seed = PcNext.seedNew();
        check(seed != null && seed.length == 32, "a new seed is 32 bytes");
        boolean zero = true;
        for (byte b : seed) if (b != 0) zero = false;
        check(!zero, "the seed is not all zero");

        String words = PcNext.seedToWords(seed);
        check(words != null && words.split(" ").length == 24, "there are 24 words");

        byte[] back = PcNext.wordsToSeed(words);
        check(Arrays.equals(seed, back), "the words give the same seed back");

        String address = PcNext.addressFromSeed(seed);
        check(address != null && address.startsWith("pchy3_"), "the address is a hybrid address");
        check(PcNext.addressValid(address), "its own address is valid");
        check(address.equals(PcNext.addressFromSeed(back)), "the restored seed gives the same address");

        // The pinned phrase: Java must reach the address the C++ tests pin, or a restore on a phone
        // would land somewhere else.
        StringBuilder known = new StringBuilder();
        for (int i = 0; i < 23; ++i) known.append("abandon ");
        known.append("art");
        byte[] ks = PcNext.wordsToSeed(known.toString());
        String pinned = PcNext.addressFromSeed(ks);
        System.out.println("  the zero seed's address: " + pinned);
        check("pchy3_c4d9b67cfa1646f96810c6d8b15f46a570b22bdd".equals(pinned),
              "Java reaches the same pinned address as C++");

        // Failures arrive as exceptions carrying the reason, not as nulls.
        try {
            PcNext.wordsToSeed("abandon abandon abandon");
            check(false, "three words should have thrown");
        } catch (IllegalStateException e) {
            check(e.getMessage() != null && e.getMessage().contains(":"), "the throw carries the core's reason");
        }
        try {
            PcNext.addressFromSeed(new byte[8]);
            check(false, "a short seed should have thrown");
        } catch (IllegalArgumentException e) {
            check(true, "a short seed is refused as an argument error");
        }
        try {
            PcNext.seedToWords(null);
            check(false, "a null seed should have thrown");
        } catch (IllegalArgumentException e) {
            check(true, "a null seed is refused");
        }
        check(!PcNext.addressValid("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), "another chain's address is not valid");
        check(!PcNext.addressValid(null), "a null address is not valid");

        // Wiping through JNI, which is how the app forgets a seed.
        PcNext.wipe(seed);
        boolean wiped = true;
        for (byte b : seed) if (b != 0) wiped = false;
        check(wiped, "wipe zeroes the array Java holds");

        // Paying, through JNI. Twenty primes of 0.95 P and one ring holding that must not be touched.
        long[] rings = new long[21];
        String[] assets = new String[21];
        int[] indexes = new int[21];
        String[] amounts = new String[21];
        for (int i = 0; i < 20; ++i) {
            rings[i] = 0;
            assets[i] = Integer.toString(40433 + i * 2);
            indexes[i] = 0;
            amounts[i] = "950000";
        }
        rings[20] = 1;
        assets[20] = "99991";
        indexes[20] = 0;
        amounts[20] = "5000000";

        String to = "pchy3_8e376d88d739fb09cdab94b8e60ce3121cada7a1";
        String plan = PcNext.planPayment(rings, assets, indexes, amounts, to, "12000000", "10", 1);
        check(plan != null && plan.contains("\"amount\":\"12000000\""), "the plan pays what was asked");
        check(plan != null && plan.contains("\"fee\":\"130\""), "the fee is the rate times the pieces");
        check(plan != null && !plan.contains("99991"), "the plan leaves the ring holding alone");

        byte[] payer = PcNext.seedNew();
        byte[] frame = PcNext.signPayment(payer, "pcnext-testnet-9", rings, assets, indexes, amounts, to,
                                          "12000000", "10", 1, false, null);
        check(frame != null && frame.length > 1000, "a signed payment comes back as bytes");
        byte[] registered = PcNext.signPayment(payer, "pcnext-testnet-9", rings, assets, indexes, amounts, to,
                                               "12000000", "10", 2, true, "invoice 7");
        check(registered != null && registered.length < frame.length,
              "a registered key makes a smaller payment than an unregistered one");

        try {
            PcNext.planPayment(rings, assets, indexes, amounts, to, "999000000", "10", 1);
            check(false, "more than the holdings should have thrown");
        } catch (IllegalStateException e) {
            check(true, "money that is not there is refused");
        }
        try {
            PcNext.planPayment(new long[2], assets, indexes, amounts, to, "12000000", "10", 1);
            check(false, "mismatched arrays should have thrown");
        } catch (IllegalArgumentException e) {
            check(true, "holdings arrays of different lengths are refused");
        }
        PcNext.wipe(payer);

        System.out.println("jni check: " + (failures == 0 ? "PASS" : "FAIL") + " (" + checks + " checks)");
        if (failures != 0) System.exit(1);
    }
}
