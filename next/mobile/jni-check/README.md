# Running the JNI layer, not just compiling it

`PcNext.java` is the Java form of what the app's Kotlin object declares; its class name and every
signature must match `../pcnext_jni.cpp`, and `RegisterNatives` checks them when the library loads.
`Check.java` calls the whole surface and compares what comes back against the address the C++ tests
pin, so a phone that restored from those words would reach the same place.

This is not part of the ordinary build. Android's Gradle builds the real `.so` against the NDK, where
everything is position-independent; here a shared object has to be linked by hand, because forcing
position-independent code on every static library would change how the validator's arithmetic is
compiled to buy a check.

With a JDK installed (`default-jdk-headless` is enough; a headless one has no AWT, which is why the
build looks for `jni.h` itself rather than using CMake's `find_package(JNI)`):

    mkdir build-pic && cd build-pic
    JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 cmake .. \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DPRIMECHAIN_WITH_JNI=ON \
        -DPRIMECHAIN_WITHOUT_PLONKY3=ON -DCMAKE_BUILD_TYPE=Release
    make -j1 pcnext primechain_next_mobile

    g++ -shared -o libpcnext.so \
        -Wl,--whole-archive libpcnext.a -Wl,--no-whole-archive \
        libprimechain_next_mobile.a libprimechain_next_shared.a \
        libprimechain_mldsa65.a libprimechain_mldsa87.a libprimechain_stark.a \
        -lgmpxx -lgmp -lcrypto

    cd ../next/mobile/jni-check
    javac -d . com/primechain/wallet/PcNext.java Check.java
    java -Djava.library.path=<where libpcnext.so is> -cp . Check

It should print the pinned address and `jni check: PASS (16 checks)`.

The linked library needs no JVM symbols at all: every call goes through the `JNIEnv` function table,
which `nm -D --undefined-only` confirms. That is why the same sources load under Android's runtime
without anything further.
