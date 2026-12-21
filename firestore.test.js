const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_security_1";
const BOB_UID = "bob_security_2";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function validProfile(uid, ts) {
  return {
    userId: uid,
    displayName: "Mohammed",
    lastSecurityScore: 96,
    lastThreatCount: 0,
    lastScanMillis: Date.now() - 5000,
    masterProtectionEnabled: true,
    appLanguage: "AR",
    totalSyncedScans: 1,
    createdAt: ts,
    updatedAt: ts,
  };
}

function validReport(uid, ts) {
  return {
    userId: uid,
    scanType: "QUICK",
    securityScore: 96,
    scannedCount: 84,
    threatCount: 0,
    summary: "لم يتم العثور على تهديدات",
    createdAt: ts,
    updatedAt: ts,
  };
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated user cannot read or write profiles or scan reports", async () => {
  const db = testEnv.unauthenticatedContext().firestore();
  const past = new Date(Date.now() - 1000);
  await assertFails(db.collection("users").doc(ALICE_UID).get());
  await assertFails(db.collection("users").doc(ALICE_UID).set(validProfile(ALICE_UID, past)));
  await assertFails(db.collection("users").doc(ALICE_UID).collection("scan_reports").get());
  await assertFails(
    db.collection("users").doc(ALICE_UID).collection("scan_reports").doc("rep_1").set(validReport(ALICE_UID, past))
  );
});

test("Owner can create and partially update profile while preserving immutable fields", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const created = new Date(Date.now() - 5000);

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set(validProfile(ALICE_UID, created))
  );

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).update({
      lastSecurityScore: 100,
      lastThreatCount: 0,
      masterProtectionEnabled: true,
      appLanguage: "EN",
      totalSyncedScans: 2,
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Reject ghost field / shadow update
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      isAdmin: true,
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Reject mutating createdAt
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      createdAt: new Date(Date.now() - 500),
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Reject future timestamp
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      lastSecurityScore: 88,
      updatedAt: new Date(Date.now() + 60000),
    })
  );
});

test("Cross-user access to profile and scan_reports is denied", async () => {
  const past = new Date(Date.now() - 5000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection("users").doc(BOB_UID).set(validProfile(BOB_UID, past));
    await db.collection("users").doc(BOB_UID).collection("scan_reports").doc("rep_b").set(validReport(BOB_UID, past));
  });

  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  await assertFails(aliceDb.collection("users").doc(BOB_UID).get());
  await assertFails(aliceDb.collection("users").doc(BOB_UID).update({ lastSecurityScore: 0, updatedAt: past }));
  await assertFails(aliceDb.collection("users").doc(BOB_UID).collection("scan_reports").get());
  await assertFails(aliceDb.collection("users").doc(BOB_UID).collection("scan_reports").doc("rep_b").delete());
  await assertFails(aliceDb.collection("users").get());
});

test("Owner scan_reports create, list, update, delete & schema enforcement", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const past = new Date(Date.now() - 5000);
  const reports = aliceDb.collection("users").doc(ALICE_UID).collection("scan_reports");

  // Empty collection list query must succeed for owner
  await assertSucceeds(reports.orderBy("createdAt", "desc").limit(20).get());

  // Valid create (no @DocumentId id field)
  await assertSucceeds(reports.doc("rep_1").set(validReport(ALICE_UID, past)));

  // Reject extra id field
  await assertFails(reports.doc("rep_2").set({ id: "rep_2", ...validReport(ALICE_UID, past) }));

  // Reject invalid scanType enum
  await assertFails(reports.doc("rep_3").set({ ...validReport(ALICE_UID, past), scanType: "INVALID" }));

  // Reject out-of-range score
  await assertFails(reports.doc("rep_4").set({ ...validReport(ALICE_UID, past), securityScore: 150 }));

  // Valid list query mirroring CloudSecurityRepository
  await assertSucceeds(reports.orderBy("createdAt", "desc").limit(20).get());

  // Valid partial update
  await assertSucceeds(
    reports.doc("rep_1").update({
      summary: "تم التحديث",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Valid delete
  await assertSucceeds(reports.doc("rep_1").delete());
});
