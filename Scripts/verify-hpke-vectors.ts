// Opens the committed sealed identity seeds with the independent Java HPKE receivers (P-256
// legacy entries and X-Wing entries).
// Needs a Java 17+ JDK and bcprov-jdk18on-1.83.jar.
// BCPROV_JAR=/path/to/bcprov-jdk18on-1.83.jar deno run --allow-read --allow-run --allow-write --allow-env=BCPROV_JAR Scripts/verify-hpke-vectors.ts
const root = new URL("..", import.meta.url).pathname;
const fixture = JSON.parse(await Deno.readTextFile(`${root}/Tests/Vectors/identity-seed.json`));
const classes = await Deno.makeTempDir({ prefix: "diem-hpke-" });
try {
  const compile = await new Deno.Command("javac", { args: ["-d", classes,
    `${root}/Android/src/main/java/org/diem/crypto/P256HPKE.java`,
    `${root}/Android/src/test/java/org/diem/crypto/HPKEVectors.java`],
  }).output();
  if (!compile.success) throw new Error(new TextDecoder().decode(compile.stderr));
  for (const vector of fixture.vectors) for (const v of vector.sealed) {
    const run = await new Deno.Command("java", { args: ["-cp", classes, "org.diem.crypto.HPKEVectors",
      v.recipientPrivateKey, v.recipientPublicKey, v.encapsulatedKey,
      v.ciphertext, v.context, vector.entropy],
    }).output();
    if (!run.success) throw new Error(new TextDecoder().decode(run.stderr));
  }
  console.log(`Opened ${fixture.vectors.length * 2} sealed identity seeds with the Java receiver.`);

  // The X-Wing entries, sealed by Swift, through the Android X-Wing receiver.
  // XWingHPKE uses BouncyCastle (bcprov-jdk18on 1.83, as Android/build.gradle.kts does): set
  // BCPROV_JAR to its jar.
  const bcprov = Deno.env.get("BCPROV_JAR");
  if (!bcprov) throw new Error("Set BCPROV_JAR to bcprov-jdk18on-1.83.jar to open the X-Wing entries");
  const xwing = await new Deno.Command("javac", { args: ["-cp", bcprov, "-d", classes,
    `${root}/Android/src/main/java/org/diem/crypto/XWingHPKE.java`,
    `${root}/Android/src/main/java/org/diem/crypto/SealedSeed.java`,
    `${root}/Android/src/test/java/org/diem/crypto/XWingHPKEVectors.java`],
  }).output();
  if (!xwing.success) throw new Error(new TextDecoder().decode(xwing.stderr));
  let opened = 0;
  for (const vector of fixture.vectors) for (const v of vector.xwingSealed) {
    const run = await new Deno.Command("java", { args: ["-cp", `${classes}:${bcprov}`, "org.diem.crypto.XWingHPKEVectors",
      v.recipientSeed, v.recipientPublicKey, v.encapsulatedKey, v.ciphertext, v.context, vector.entropy],
    }).output();
    if (!run.success) throw new Error(new TextDecoder().decode(run.stderr));
    opened++;
  }
  console.log(`Opened ${opened} X-Wing sealed identity seeds with the Java receiver.`);
} finally {
  await Deno.remove(classes, { recursive: true });
}
