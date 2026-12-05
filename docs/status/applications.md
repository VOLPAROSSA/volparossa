# Application and shared-service trial records

For the current checkpoints and open work, see the [implementation status](../IMPLEMENTATION_STATUS.md).

## Public cooperative compute and source maintenance

On 5 December 2026, Core merged four changes at `5d968938aea186a806769f77f55706084032aee2`. Each change passed its own disposable twelve-node trial. [Protected merge](https://github.com/VOLPAROSSA/volparossa/pull/549)

| Source | Observed product behavior | Hosted evidence |
| --- | --- | --- |
| `a1d7957389ab4064325bf87f3e5225acd6066296` | Signed task eligibility refused ordinary brokers for a restricted public task. In a separate positive case the same owner retained the completed row and moved unfinished work to a third compatible broker after worker loss. | [Peer recovery](https://github.com/VOLPAROSSA/volparossa/actions/runs/47528454597), [Quality](https://github.com/VOLPAROSSA/volparossa/actions/runs/47530528369) |
| `ac15554afcf63a7dc7b3f5bffd779003a39fe0f6` | The recipient reopened the original signed public assessment bundle offline, checked both judgments and opposite-peer reviews, and rejected the same selected reviewers in reversed order. | [Retained assessment](https://github.com/VOLPAROSSA/volparossa/actions/runs/47528090172), [Quality](https://github.com/VOLPAROSSA/volparossa/actions/runs/47528006546) |
| `d1854c7f372d5520e141091ca2d75174e29e5f76` | Three nodes performed 8, 9 and 10 optimizer updates. A fourth key signed the holdout from a disjoint public passage. On its seven target tokens the pinned base loss was 4.38255 and aggregate loss 3.72718. Cold import and inference succeeded. Contributor-as-validator and wrong-validator publication both failed. | [Adapter aggregation](https://github.com/VOLPAROSSA/volparossa/actions/runs/47528548231), [Quality](https://github.com/VOLPAROSSA/volparossa/actions/runs/47529535714) |
| `5f91e1df73ab43607988caeaebd63cfb42c18693` | The receiver recovered the 506-byte public Git bundle from a custody peer. Two pre-enrolled fixture approvers signed the same decision. Wrong authority, stale predecessor, reordered signatures and incomplete quorum failed. Read-back confirmed the predecessor after verification. | [Ref verification and custody](https://github.com/VOLPAROSSA/volparossa/actions/runs/47528344818), [Quality](https://github.com/VOLPAROSSA/volparossa/actions/runs/47528345032) |

On cumulative source `552a48ba4b221bafe7dcf3daab29f21827e71cc8`, public custody passed. Recovery stopped during route selection before the public workflow began. The first assessment subject deposit returned zero confirmed holders before the assessment workflow began. Both runs completed guest cleanup and preserved host-state readback. The version-two owner-enrolled autonomous aggregation run passed. The owner published the approved aggregate and local successor, then a different node cold-fetched and used the selected weights. After corruption of the approved local extraction, restart restored the approved aggregate and a peer completed a new job. Corrupting that aggregate produced `aggregate_retirement_no_verified_predecessor` and withdrew broker admission. Both retries passed on that same commit. A third broker completed the unfinished job after worker loss. Offline verification reopened the retained assessment and rejected reversed reviewer order with `compute_policy_bundle_selected_authorities`. [Recovery retry](https://github.com/VOLPAROSSA/volparossa/actions/runs/47531831524), [assessment retry](https://github.com/VOLPAROSSA/volparossa/actions/runs/47531833857). [Custody](https://github.com/VOLPAROSSA/volparossa/actions/runs/47530309169), [recovery](https://github.com/VOLPAROSSA/volparossa/actions/runs/47530309130), [assessment](https://github.com/VOLPAROSSA/volparossa/actions/runs/47530309246), [autonomous aggregation](https://github.com/VOLPAROSSA/volparossa/actions/runs/47530309225)

Independent organizations, general model improvement, poisoning resistance, autonomous source publication, release authority, deployment and full B03/B05/B06 acceptance remain open. The read-only ref decision authenticates its attached evidence. Its observed evidence was a custody fetch receipt.

## Mail shared Debian installation

The shared installer assembled the original Mail `fd59f891` package, Core
`0e79f937` package pair and bootstrap `3d08b61a` into one Debian 13 amd64
development archive. The hosted trial on `8eba155c` rejected a modified
manifest, previewed a clean transaction, then installed Mail `0.1.7-1` and Core
`0.1.0-1` with its DNS worker. Core services stayed disabled. With the two
bundled Core archives removed, a second Mail installation kept both installed
Core binaries and package versions. The Mail owner obtained the installed Core
version and the expected request for explicit operator access.
[Installer archive and transcript](https://github.com/VOLPAROSSA/volparossa/actions/runs/47130893927/attempts/1)

Core `2ecee8bf` then installed the actual Cloud package at `d29e5da3` through
the same bootstrap after Mail. The Cloud installer ran without its bundled
Core archives. The Cloud CLI launched under an ordinary account. After Cloud
removal, the Core pair and Mail retained their installed versions and the
recorded executable hashes matched.
[Cloud producer](https://github.com/VOLPAROSSA/volparossa-cloud/actions/runs/47134280072/attempts/1)
· [Mail then Cloud installation and transcript](https://github.com/VOLPAROSSA/volparossa/actions/runs/47134887926/attempts/1)

Core `9409f36d` repeated the shared installation with Mail `0.1.7-2` at
`5b2e200f`. The installed Mail command prepared the selected owner profile
twice and retained its private registration before the same Cloud installation
and removal. On the exact same Mail package producer, Thunderbird also opened
in the isolated owner's X11 session and loaded the matching paired add-on.
[Shared install with first-launch preparation](https://github.com/VOLPAROSSA/volparossa/actions/runs/47139235129/attempts/1)
· [Mail native first launch](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47137872446/attempts/1)

Mail `0.1.7-3` at `8bc91214` opened its installed desktop entry through GIO
as an ordinary Debian 13 user. It created a private default profile, activated
the packaged paired add-on and displayed the name and email address fields in
Thunderbird's account form. The shared installer trial at Core `2741e459`
installed this exact package on clean Debian 13, prepared the default profile
twice and then installed and removed Cloud with the same Core package pair
and executable hashes.
[Rendered first launch](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47150026737/attempts/1)
· [Standalone installers and shared installation trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/47151089572/attempts/1)

Mail `de661d61` installed the same standalone Mail `0.1.7-3` archive and Core
`0.1.0-1` on clean Debian 13 amd64. The packaged Thunderbird used its private
profile and active paired add-on to send one synthetic message through ordinary
SMTP to a pinned Stalwart fixture on loopback. After Thunderbird quit, the same
profile reopened the message over IMAP with implicit TLS. The test matched the
original Message-ID, subject and body and verified that an untrusted
certificate was refused.
[Original round-trip run and receipt](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47169557774/attempts/1)

The separate KVM lifecycle at `0e79f937` installed and removed two dependency
fixtures while preserving the running Core agent and its identity.
[Core KVM lifecycle](https://github.com/VOLPAROSSA/volparossa/actions/runs/47119808989/attempts/1)

The Mail attachment trial at Core `8e66d8ac` installed Mail `0.1.7-1` against
the running packaged Core without using the bundled Core packages. An ordinary
user was denied until explicitly added to the operator group. Mail then wrote
its owner-private configuration for the live control socket. Removing Mail
kept the same Core process, socket and identity. The guest package phase exited
with status zero, and Mail `0.1.7-2` ships the same Core setup and socket
adapter bytes. The subsequent topology stopped at
`A08_MPQUIC_ROUTE_DISCONNECT_FAILED`, and the workflow retained the successful
package receipt with the failed topology report. The original export omitted
the failing command's output and status. The harness now retains those files
for diagnosis.
[Package and topology receipts](https://github.com/VOLPAROSSA/volparossa/actions/runs/47135816800/attempts/1)

The separate `4abd7650` control completed A01–A15 with the optional Mail
installation absent. Its A08 route disconnect exited zero and cleanup passed.
The original A08 failure remains unresolved.
[Topology control](https://github.com/VOLPAROSSA/volparossa/actions/runs/47146671033/attempts/1)

The shared installer trial on `e15e5a01` exercised both installation orders on
clean Debian 13 amd64 containers. Mail `0.1.7-3` and Cloud `0.1.0~dev1` each
installed a missing Core `0.1.0-1` with its DNS worker. The second application
reused both packages with its own Core archives removed. Both sequences refused
the modified installer manifest, kept Core services disabled, prepared the Mail
profile twice and removed the second app while retaining the first and Core.
The two download archives are byte-identical to the earlier tested downloads.
[Both installation orders and transcripts](https://github.com/VOLPAROSSA/volparossa/actions/runs/47161956545/attempts/1)

The refreshed shared bootstrap at `80b2e960` classified an unmanaged Core
executable as incompatible before installing either app. Both real installer
trials at `2edc4a29` preserved the unmanaged executable byte for byte and left
the app and package-managed Core absent. After the fixture removed the manual
copy, both installation orders passed on Debian 13. The second application
reused Core `0.1.0-1` and its matching DNS worker.
[Development downloads and transcripts](https://github.com/VOLPAROSSA/volparossa/actions/runs/47172819652/attempts/1)

Mail at `d8b0761f` runs the paired commands through the package launcher in the
selected Thunderbird profile. The native Debian 13 trial reported different
address books for the two enrolled profiles and preserved the ordinary
Thunderbird account's address book. The packaged Signal runtime generated the
public prekey bundle. With the shared bootstrap at `f1d3e842`, the upgrade from
Mail `0.1.7-3` to `0.1.7-4` preserved the same profile directory, preferences,
pairing address book, encrypted owner identity and installed Core pair. Both
fresh installation orders passed with Cloud `0.1.0~dev1`.
[Native Mail package](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47180312493/attempts/1)
· [New development downloads and installer receipts](https://github.com/VOLPAROSSA/volparossa/actions/runs/47181969092/attempts/1)

Core `03d537c4` tested the Mail `0.1.8-4` development bundle with the
paired-send preference. Both Mail and Cloud installed the Core `0.1.0-1` pair
on clean Debian 13. The second application reused that pair with its Core
archives removed. The explicit Mail upgrade from `0.1.7-4` kept the enrolled
profile, paired address book, encrypted identity and installed Core.
[Development downloads and upgrade transcript](https://github.com/VOLPAROSSA/volparossa/actions/runs/47206277579/attempts/1)

The standalone Mail `0.1.7-4` download passed the ordinary-mail round trip on
Mail `9ed2413e`. Packaged Thunderbird sent the synthetic message through SMTP
and opened it from the same profile over IMAP TLS. The protected paired-delivery
trial used the same packaged client files. Two independent custodians retained
the encrypted message while the owners took turns offline, and the receiving
Stalwart verified all 90,139 original MIME bytes before acknowledgement.
[Standalone Thunderbird round trip](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47183138969/attempts/1)
· [Protected paired delivery](https://github.com/VOLPAROSSA/volparossa/actions/runs/47179643313/attempts/1)

Mail `87ded3f5` packaged the optional Stalwart Community owner mailbox
`0.16.24-1` with the same installer. On clean Debian 13, Mail installed the
Core pair and the owner package reused it without bundled copies of Core.
The owner package created its system account and left the service disabled.
In a private systemd test on a hosted Ubuntu runner, the packaged initializer
created one mailbox and refused to replace it. The packaged service returned
the original SMTP message through JMAP and IMAP TLS before and after a forced
restart. The test rejected an untrusted certificate. The installed removal
hook stopped and disabled the service, and package purge kept the SQLite
mailbox. Public SMTP reception still needs the operator's separate gateway.
[Owner mailbox candidate and service receipt](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47193705040/attempts/1)

The disposable twelve-node trial on `98441a0e` installed the same Mail and
Cloud archives. Mail attached to the same Unix socket that Cloud's packaged file
commands used for protected storage. The running packaged Core retained the
same process, socket and identity. Cloud committed 799,146 encrypted bytes with
eight fragment copies and confirmed lease renewal. Six protected restorations
reproduced the 786,433-byte owner file after the source and one provider stopped
and local ciphertext was removed. All three providers reported zero leases and
charges after deletion. The host network snapshot matched and cleanup left
zero owned objects. The trial covers the selected owner file and development
installers. Cloud account migration and writable synchronization remain open.
[Source, package and protected storage receipts](https://github.com/VOLPAROSSA/volparossa/actions/runs/47162149426/attempts/1)

## Mail Linux and public AI

- The published paired-mail Linux alpha is Mail `c6208eb9`. Native Thunderbird
  157.0 delivered original MIME into an owner Stalwart Inbox. Two providers
  acknowledged import and automatic pickup reconnected. Core `e5daf201`
  independently verified the protected 90,139-byte delivery while the sender
  and recipient took turns offline. Both acknowledgements matched and the next
  fetch was empty. [Release native trial](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/46917664010)
  · [Routed delivery receipts](https://github.com/VOLPAROSSA/volparossa-mail/tree/bd8aa04a29bc250284da0ba2d6fe5883cd8d60de/docs/evidence)
- The native owner trial at Mail `b8d92ed8` delivered a 922-byte ordinary SMTP
  message through loopback Stalwart with the paired add-on installed and
  observed no paired delivery for that message. The normal native trial at
  Mail `089a916e` repeated ordinary SMTP and paired custody and verified
  automatic Stalwart restart with the same SQLite mailbox.
  [Native owner trial](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/46936794225)
  · [Mailbox lifecycle trial](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/46957270202)
- Mail `c06b9f3` disabled private send for an unpaired recipient in native
  Thunderbird. Reopening an already selected draft confirmed the original
  delivery. The receiver got one message, acknowledged by two providers.
  Ordinary SMTP still worked without sending that message to peers.
  The archive SHA-256 is
  `ce2195ca1e39dcc9522a1cdb410f7aaa05b525f7d6f9714c8c691a74978ab1e1`.
  The 0.1.2 and 0.1.3 packages were compared in five synthetic states at two
  pane widths in light and dark. [Native delivery](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47001349348)
  · [Visual comparison](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47006104097)
  · [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/54)
- Mail `7b00881e` kept the originally selected draft when Thunderbird cleared
  the selection while opening its review. Native delivery reached one recipient
  with two acknowledgements. Reopening the delivery produced no duplicate.
  Ordinary SMTP remained available. The 0.1.4 candidate archive SHA-256 is
  `f39739b4cb68009e9dceece798e9d9f8f5d20424ba7a49f3ec548d8d36b20b34`.
  The upgrade from 0.1.2 and rollback reopened the same saved draft in the same
  profile. A separate native test with a synthetic broker ran the exact public
  AI archive alongside the 0.1.4 candidate and preserved the paired host on AI
  removal. [Native delivery](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47009985456)
  · [Selection comparison](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47010687084)
  · [Upgrade, rollback and AI compatibility](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47013372549)
- Mail `f1a130c1` opened a private review from the native Thunderbird composer
  after the owner granted compose access and saved the draft locally. The trial
  refused an unpaired recipient, delivered one message with two verified
  acknowledgements, and kept ordinary SMTP available. The tested tree merged
  as `4d5a0ad6`. The 0.1.5 archive SHA-256 is
  `6df02b39fdfbb4a1deb30ed3998003e3c656179b010eeea006f565dd7442ada7`.
  The same archive upgraded from 0.1.2 and rolled back with the original profile
  and draft. A separate native test with a synthetic broker confirmed that the
  public AI extension could coexist with 0.1.5 and be removed independently.
  [Native delivery](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47025858318)
  · [Visual comparison](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47026450840)
  · [Upgrade, rollback and AI compatibility](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47025970426)
  · [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/60)
- Mail `b9a613a5` installed the new native registration atomically after
  saving the original. Thunderbird reopened the same 0.1.2 draft after the
  upgrade and after returning to 0.1.2. The trial also verified ordinary SMTP,
  paired delivery and two import acknowledgements. The exact archive SHA-256
  is `06e97a1621226137fde66070912b1166a38e8a60e7ed7fe472b88757a8cfb3b7`.
  [Native trial](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47035812933)
  · [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/64)
- Core `dbe8eaac` and Mail `00bcec41` verified peer delivery of two 2,339-byte
  update feeds with zero origin bytes over the protected path. The enrolled TUF
  root authorized the first package. The second feed completed peer transport
  but failed release authorization, preserving the first staged package. Eight
  protected Exit flows completed during the Mail phase. The runner verified
  complete cleanup and identical host baselines.
  [Joined peer trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/47036140550)
  · [Core CLI integration](https://github.com/VOLPAROSSA/volparossa/pull/510)
  · [Mail intake integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/63)
- Mail `558822b6` verified that a disposable Thunderbird installation could
  install the exact local XPI from its extension policy and reopen the same
  saved draft. Since Thunderbird's policy rejects downgrades, the recovery
  fixture restored the original native host and used the retained add-on code
  with a higher synthetic manifest version. The draft and address book were
  preserved. This uses a synthetic recovery release in the disposable profile.
  [Managed recovery receipt](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47037355853/artifacts/15685729593)
  · [Direct downgrade trial](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47036815753)
  · [Managed trial changes](https://github.com/VOLPAROSSA/volparossa-mail/pull/65)
- Mail `f5cd8c0` selected a signed package through the updater for an enrolled
  Thunderbird profile. The running profile blocked selection. While the
  updater held the lock, a competing Thunderbird startup was refused and the
  lock inode stayed intact. The policy then installed the exact selected XPI
  (0.1.6) and reopened the original draft with the previous package retained.
  Paired delivery and ordinary SMTP passed in the full native run. The tested
  tree merged as `6d7dc813`. The trial uses disposable release authorities.
  [Full native run](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47047146391)
  · [Selection receipt](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47047146391/artifacts/15691611282)
  · [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/68)
- Mail `479b439f` checked exact enrolled XPI bytes and the local Signal runtime
  at Thunderbird startup. A second profile with the same add-on and native
  registration could not change the last check for the enrolled profile.
  [Profile-bound startup receipt](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47049352591/artifacts/15691133251)
  · [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/69)
- Mail `1db95ddb` installed an intentionally faulty signed test package and
  observed startup failure. The updater refused ordinary progression and a
  recovery targeting the wrong package. Owner pause deferred the authorized
  recovery. After resume, Thunderbird loaded the healthy higher-version package
  and a subsequent ordinary successor, preserving the original draft and the
  failed package's receipt. The full native run also passed paired delivery and
  ordinary SMTP. The trial uses disposable release authorities.
  [Signed recovery receipt](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47051199014/artifacts/15693465898)
  · [Full native run](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47051199014)
  · [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/70)
- Core `fbfd68c7` and Mail `d4e69f9` ran the actual systemd user timer against
  the packaged Core socket inside a disposable Debian 13 topology. The
  signed 0% offer deferred. The signed 100% offer selected the exact 0.1.7
  archive and retained the previous package, saved draft, profile, policy
  and native registration. A selected peer held both signed feeds (71,426
  and 71,428 bytes). The publisher copies were removed before each tick,
  and eight protected Exit TLS flows completed. The owner and private
  runtime were removed, with identical guest parent network snapshots.
  The selected archive SHA-256 is
  `f36eae54c5184ba0efb4d8494e65dbb60d7c3d070218cb98d4fb750b13e69ee2`.
  The trial used disposable release authorities. Production rollout still
  needs an authorized publisher and release.
  [Core and Mail timer trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/47066707601)
  · [Original timer and custody receipts](https://github.com/VOLPAROSSA/volparossa/actions/runs/47066707601/artifacts/15701246188)
  · [Core integration](https://github.com/VOLPAROSSA/volparossa/pull/515)
  · [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/72)
- Core `5998235a` and Mail `496a03e2` repeated the protected timer trial
  using the actual Mail operator exporter for both offers. The exporter
  receipts matched the signed Core manifests and the selected provider's
  custody signatures. The exact archive above was deferred at 0% and
  selected at 100%. The saved draft, profile, policy and registration
  survived, eight protected Exit TLS flows completed, and the runner
  removed the disposable owner and its runtime. The trial used disposable
  release authorities.
  [Core operator feed trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/47072868678)
  · [Original export, custody and timer receipts](https://github.com/VOLPAROSSA/volparossa/actions/runs/47072868678/artifacts/15703912243)
  · [Core integration](https://github.com/VOLPAROSSA/volparossa/pull/517)
  · [Mail exporter](https://github.com/VOLPAROSSA/volparossa-mail/pull/74)
- The isolated gateway trial at Mail `3a1b6c36` used Postfix 3.10.13 on Debian 13.
  It verified STARTTLS identity, rejected unknown and external recipients
  before DATA, and delivered the queued message once after reopening the
  same Stalwart mailbox. The separate public MX deployment needs a reachable
  endpoint, DNS and delivery verification.
  [Gateway trial](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/46960410903)
  · [Gateway boundary](https://github.com/VOLPAROSSA/volparossa-mail/blob/a448d361f35c8ed1e5d3df4be8c657dc8dd5a5e2/docs/external-smtp.md)
- The follow-up at Mail `51f234a1` opened the recovered message through the
  installed owner's IMAPS listener in a fresh Thunderbird 157.0 profile. It
  preserved the queue ID and exact MIME, verified the displayed Message-ID,
  subject and body, and removed the disposable profile after exit.
  [Native gateway run](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/47014729304)
  · [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/58)
- Mail `4780d327` installed the separate public AI archive alongside the
  paired alpha in native Thunderbird 157.0. The archive SHA-256 is
  `f3f3c74bc895ea4b00b6c7040bb7bcdf60003b0909fa1938a8f8ad4351de1db4`.
  The package uses a same-user Core service socket and explicitly approved
  public text. Its XPI and native host matched the live peer trial byte for
  byte. [Native installation trial](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/46964263506)
- Core `caa4aa81` verified 21 signed peer jobs, two synthesis levels and the
  answer displayed by Thunderbird. A second task was cancelled with two
  active workers. The observer verified consent and worker cleanup. It tied
  455 completed Exit TLS flows to the two observed protected route contexts.
  Neither context reported a failed flow. The report verified complete cleanup
  and identical host baselines. [Protected native trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/46973841558)
  · [Exact Core integration](https://github.com/VOLPAROSSA/volparossa/pull/494)
- Core `753d0c2f` repeated the protected Mail trial with worker timing from
  the verified terminal receipts. Thunderbird displayed the answer 17 minutes
  and 5 seconds after consent. Across completed jobs, worker elapsed time
  summed to 140.5 seconds for the two original fragments, 722.9 seconds for
  the 16 refinement jobs and 107.9 seconds for the three synthesis jobs.
  Refinement accounted for about 74% of the sum. Peer work can overlap.
  The same Linux archive still matched the XPI and native host bytes.
  [Native timing trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/46982156289)
  · [Timing integration](https://github.com/VOLPAROSSA/volparossa/pull/501)
- The concise-answer experiment at Core `9d321adb` used the same public source,
  question, model and installed add-on as the measured trial. The native
  report passed. Time from consent to the displayed answer was 5 minutes
  and 27 seconds. Refinement used 6 jobs through depth three, compared with
  16 jobs through depth four in the reference run. Total worker time across
  jobs decreased from 971.3 to 382.7 seconds. The answer hash changed. An
  independent semantic comparison on other public tasks remains open, and
  the concise prompt remains an experiment.
  [Exact comparison run](https://github.com/VOLPAROSSA/volparossa/actions/runs/46989127072)
  · [Experiment](https://github.com/VOLPAROSSA/volparossa/pull/503)
- Core `1518e5bb` displayed the peer answer and cancelled the second task
  before a `CUSTODY_ROUTE_CHANGED` failure. Core `6d03a3b0` stopped during
  the first task when the route sampler rejected an observation.
  [Earlier native trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/46933622165)
  · [Sampler failure](https://github.com/VOLPAROSSA/volparossa/actions/runs/46968562857)
- Core `1208aef8` added [owner-controlled archival](../COOPERATIVE_BROWSER.md)
  for reconciled public tasks. The hosted workspace tests preserved original
  evidence at the 32-task limit, verified that archival restores storage
  capacity, and rejected a task whose backend returned without confirming
  cleanup. The earlier native trial provisioned the model and runtime inside a
  disposable guest. Regular Linux desktop provisioning still needs proof.
  [Core workspace suite](https://github.com/VOLPAROSSA/volparossa/actions/runs/47080017541)
  · [Core integration](https://github.com/VOLPAROSSA/volparossa/pull/519)
- Core `8fd05d43` ran native Thunderbird and the public compute service
  under a separate desktop account. The Core socket uses the package access
  policy. It accepted the operator group and refused the unrelated account. The
  agent UID could not open the operator's signer, passphrase or retained
  task file. Two live peers completed 21 jobs and two synthesis levels.
  The native cancellation stopped two active workers. The fixture removed
  the account, group, private directory and socket. Mail's bundle verifier
  matched the same archived add-on and host bytes. The exact guest reused
  its prepared model and runtime. [Native account trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/47097229922)
  · [Core integration](https://github.com/VOLPAROSSA/volparossa/pull/521)
- Core `9bc66842` installed the pinned 360M model and all 38 Python wheels
  as a regular Debian 13 UID in a network-disabled container. The verified
  input supplied original model and wheel files. The installer built and
  tested the virtual environment at its final private location. A second
  invocation preserved the existing receipt. A distributable model bundle
  and a fresh Thunderbird trial using this installer remain open.
  [Offline installation proof](https://github.com/VOLPAROSSA/volparossa/actions/runs/47104823212)
  · [Core integration](https://github.com/VOLPAROSSA/volparossa/pull/522)

## Development branches — 18 November 2026

The central build follows the [owner’s development mandate](../development/GOAL.md#autonoom-onderhoud-en-updates).
Each trial below identifies the revision it exercised. The default branches now
include the [Studio editor export](https://github.com/VOLPAROSSA/volparossa/pull/342),
the [Weather decoder rebuild](https://github.com/VOLPAROSSA/volparossa/pull/350),
the [Image owner recovery key](https://github.com/VOLPAROSSA/volparossa-image/pull/21)
and the [Bank TEST transfer example](https://github.com/VOLPAROSSA/volparossa-bank/pull/13).

- The [integrated Core quality run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44372813034)
  passed its Storage contracts, build, integration and unprivileged quality
  jobs on `dc5a1bac`. Cargo reported 4,476 passed and 21 ignored in the
  workspace test step. The topology and application trials below identify
  the source revisions they each exercised.
  The [subsequent combined Quality run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44401197512)
  passed all three jobs on `6350130d`, which integrates the Storage bind
  diagnostic, exact release selection and restored-site deployment fixture.
  Its workspace test step reported 4,493 passed, zero failed and 21 ignored.
  On `ed1764f6` the MPTCP client rechecks the signed route deadline after
  waiting for the previous flow's retirement. When the route expired during
  that wait, the adapter sent zero new helper acquisition requests. A still
  valid route issued its normal request. Both IPC regressions passed, as did
  strict Clippy and the workspace suite (4,495 passed, zero failed, 21 ignored).
  These tests isolate the admission window. The cross-application reservations
  have separate evidence in the Storage section.
  [Route lifetime quality run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44409970591)
  On the combined `94a0f06d` development revision, all three Quality jobs
  passed. The workspace step reported 4,495 passed, zero failed and 21 ignored.
  [Combined Quality run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44412027994)
- **Studio** saved an edited page, reopened it in a fresh browser context,
  verified its text and 37 px styling, and exported it. The Core CLI packed
  the four files from the 1,474-byte ZIP and the production decoder verified
  their contents. Overwrite refusal and cleanup passed on Core `9b8f92ed` and
  Studio `db6cae98`. An earlier run timed out before it confirmed the reopened
  page. [Successful paired trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44368192079)
  · [Original failure](https://github.com/VOLPAROSSA/volparossa/actions/runs/44366437457)
- **Signed site recovery** passed on Core `7208e241` and Studio `2c5e4145`.
  The CLI signed a 1,204-byte, four-asset bundle with an ephemeral test
  identity. The daemon imported it with network roles disabled, was forcibly
  terminated, reopened its cache and exported byte-identical content. A second
  browser verified the signed local preview, the four assets and the security
  headers. The receipt confirms process, listener and private-state cleanup.
  [Signed recovery trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44368339229)
- **Publisher-offline retrieval** ran in the Debian 13 topology on Core
  `dc5a1bac`. The original publisher's service, PID and listener were absent
  before and after retrieval. A fresh client received all 2,097,628 bytes of
  a four-asset test site from one independent holder with zero origin bytes.
  The site's protected-route, HTTP and cleanup checks passed when validated
  against the retained artifact. The enclosing repair scenario failed because
  its earlier restart capture rejected five IGMPv3 membership-change records.
  The Silex export and browser rendering were exercised in the separate
  signed-site trial above.
  [Original topology run and artifact](https://github.com/VOLPAROSSA/volparossa/actions/runs/44372819560)
  On `da018320` the complete repair and offline retrieval run passed. The
  independent holder retained nine chunks. A fresh client fetched all
  2,097,628 bytes from this holder and verified four HTTP assets and a range
  request with the publisher still stopped. All four network phases recorded
  zero forbidden packets and zero capture drops. The earlier repair restart
  recorded six mDNS leaves that matched the prior Linux group membership and
  its retransmission window. The fixture removed all owned objects and the
  guest host-state digests matched. The retained archive has SHA-256
  `e1a135092225929c005577203e41a8f03539a1483d726b7101793948d923a6ad`.
  [Successful full topology and archive](https://github.com/VOLPAROSSA/volparossa/actions/runs/44378301593)
  The first joined Silex-to-independent-Firefox trial stopped in strict Clippy.
  It flagged the length of the contribution test before any editor or guest
  started. The follow-up split signed test setup from the receipt checks.
  [Original joined trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44382248754)
  The follow-up joined the real editor, signed publication, independent peer
  storage and a fresh browser in one run on Core `20696912` and Studio
  `cb66fd7f`. Silex saved and reopened the edited page with its chart. The
  independent holder retained all nine chunks of the original signed export.
  While the publisher was offline, Firefox ESR 140.16.0 received all five
  files (2,358,929 bytes) from the holder, rendered the edited text at 37 px
  and decoded the 1024 × 768 chart. The origin supplied zero bytes. A 4,096-byte
  range request, guest state comparison and complete owned cleanup also passed.
  The original signed bundle SHA-256 is
  `7a8ca0a33db9854bda2045777b1ce2d6890e5bb150d72e6839e3261d099ccc1e`.
  [Joined Studio hosting trial and both receipts](https://github.com/VOLPAROSSA/volparossa/actions/runs/44384131952)
- **Owner-authorized site restoration** passed on Core `8b3d09a6`. The ordinary
  CLI activated a separately signed revision 3 that restored the exact bytes
  of revision 1 after revision 2. Replaying the same request confirmed the
  existing result and a competing signed candidate was refused. Reopening the
  owner's cache yielded the expected signed site. All three releases must be
  valid at activation. The result covers the local owner cache. Peer deployment
  remains a separate authorized operation. The streaming validator retained
  37 bytes of encoded index for a logical 256 MiB single-asset site. Its index
  bound is 262,148 bytes, in addition to chunk buffers and decoded metadata.
  [Passing restore and streaming tests](https://github.com/VOLPAROSSA/volparossa/actions/runs/44392313319)
  · [Earlier strict-lint failure](https://github.com/VOLPAROSSA/volparossa/actions/runs/44390773927)
  The publisher's `content contribute` and the reader's `content site open`
  now accept the exact reviewed manifest ID. The publisher rejected the
  original release when instructed to contribute its newly signed successor,
  even though the two releases authorize identical bytes. The reader refused
  older, newer and conflicting envelopes before opening the browser listener.
  The existing minimum revision and retained reader floor still apply. The
  hosted run on `69ba30e8` passed 68 focused tests, formatting and strict
  Clippy. Its isolated reader exercised the ordinary CLI and local HTTP
  listener with a test peer interface. The first run stopped when its
  isolated contribution test lacked the hosted namespace setup.
  [Passing paired selection tests](https://github.com/VOLPAROSSA/volparossa/actions/runs/44400389278)
  · [Initial namespace setup failure](https://github.com/VOLPAROSSA/volparossa/actions/runs/44399182634)
  A twelve-node Debian 13 trial on `060fcaa3` deployed an owner-restored,
  four-asset static site through the normal CLI. After a different revision
  2, the owner activated revision 3 for the bytes of revision 1. The
  publisher contributed the reviewed envelope without the signing key. An
  independent holder retained nine chunks. With the publisher offline, a
  fresh reader required the exact revision 3 manifest and received all
  2,097,628 bytes from that holder. The origin supplied zero bytes. All
  four HTTP assets and a 4,096-byte range passed. Cleanup left zero owned
  objects and the guest network-state digests matched. This generated-site
  trial exercised the HTTP viewer; the Silex and Firefox trial above used
  the original edited publication. The restored manifest ID is
  `df594173123ef0b495526c64b957ed9d1a1c118e8c5b1bef675fcd3f3a321b89`.
  [Restored-site deployment trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44400834835)
  · [Retained archive](https://github.com/VOLPAROSSA/volparossa/actions/runs/44400834835/artifacts/14473208812)
- **Core site tools** now stream assets to the output bundle and recheck their
  identity at read time. The CLI packed the maximum 256 assets with a process
  limit of 64 file descriptors. Its `content site confirm` command verified
  exact bytes and the final local-service receipt for an already signed site
  and rejected mismatched, interrupted and withdrawn responses. The combined
  Studio branch passed workspace tests, formatting and strict Clippy.
  [Core quality run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44367875308)
  On `4b4dadaa`, `content contribute --input` verified an existing signed
  file through the same chunk handoff as an owner cache. The exact-signature
  contribution test, strict Clippy and all three quality jobs passed. Cargo
  reported 4,476 passed and 21 ignored. The later joined Studio KVM trial
  exercised the same contribution path in its normal CLI.
  [Signed-file quality run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44383997327)
- **Cloud** exercised owner uploads, restart and private catalog recovery using
  HTTP, OpenPGP and the pinned OpenCloud SDK. GnuPG sockets now work beneath
  long owner-directory paths. On `d105f983`, 111 Node and 13 Python tests
  passed locally. The cumulative upload branch passed 139 Node tests. These
  suites used a fixture for the peer Storage interface.
  [Main-derived change](https://github.com/VOLPAROSSA/volparossa-cloud/commit/d105f983555a6c15b2859e651e1e075647dcf2c6)
  · [Cumulative upload source](https://github.com/VOLPAROSSA/volparossa-cloud/commit/998bf2d46ba51ba904500e4f223d5f7d200092dc)
  The first paired VM trial ended during baseline import before the browser
  upload. A separate local reproduction found that encryption could complete
  and the helper would then fail while returning to an inaccessible inherited
  working directory. Both CLI helpers now enter a validated owner directory.
  All 139 SDK-backed Node tests and 14 Python tests passed locally on
  `178592a3`.
  [Initial VM failure](https://github.com/VOLPAROSSA/volparossa/actions/runs/44368961729)
  · [Corrected Cloud source](https://github.com/VOLPAROSSA/volparossa-cloud/commit/178592a3881d49f839f7716a154f7ef446ecbda5)
  On Core `94ba2fb8` and Cloud `178592a3`, the real OpenCloud Files UI
  uploaded 262,145 synthetic bytes and received HTTP 201. The fixture removed
  both local ciphertext copies and stopped one provider. A restarted browser
  and service downloaded the file twice. Baseline restores, exact charges,
  retirement of sixteen peer copies and zero remaining test objects passed.
  [Successful Cloud topology](https://github.com/VOLPAROSSA/volparossa/actions/runs/44374814775)
  · [Source bindings and receipt hashes](https://github.com/VOLPAROSSA/volparossa-cloud/blob/08f3d2551ed80372693df4a69fcef70eef67fa02/docs/OWNER_UPLOADS.md#owner-upload-and-recovery-on-18-november-2026)
  Cloud `720f88f2` adds the owner command `cloud-serve.mjs resume-upload`.
  After a browser lost its source file, a restarted owner process used the
  retained ciphertext and its existing journal to complete the pending upload.
  The OpenCloud SDK listed and downloaded the result. Repeating the command
  after completion made zero additional Storage calls. The tests rejected a
  wrong owner token, a changed grant template or ciphertext, and an absent
  journal. All 141 Node and 14 Python cases passed with a fixture for the peer
  interface. Recovery requires a previously persisted deposit journal.
  [Source, usage and test coverage](https://github.com/VOLPAROSSA/volparossa-cloud/blob/720f88f2a639ef5e2eecbba18c7bb2acb93f9645/docs/OWNER_UPLOADS.md)
  Core `83d49a7a` and Cloud `720f88f2` subsequently passed the joined
  owner recovery through the original OpenCloud Files UI and Firefox ESR
  140.16.0. Its single PUT was interrupted before HTTP 201. One of eight
  copies was committed, one was uncertain and six had not been attempted.
  The original file and browser profile were removed. Two owner resume
  commands reconciled the same journal, prior leases, ciphertext and catalog
  to the same ready marker. After removing both local ciphertexts and stopping
  provider A, a fresh browser downloaded all 262,145 original bytes twice.
  Deleting the upload and baseline cleared 16 copies. All three providers
  reported zero usage and leases, with matching before/after host state.
  This trial exercises explicit owner recovery. Background maintenance
  enrollment has its own acceptance below. Reproduce with `alpha-topology.yml`
  and `scenario=cloud-private-upload-resume` on the tested Core commit.
  The archive SHA-256 is
  `0c02c37e0ba9b3d4adf234f75d49077ae3c23db3b5479cce9bef7194d05760d9`.
  The original smoke report SHA-256 is
  `4740742d8d3fa4f11d7ffba41bd50fb38e9a59a8f4df362c15977bf8892c6dae`.
  [Interrupted browser upload and owner recovery](https://github.com/VOLPAROSSA/volparossa/actions/runs/44411591772)
  An independent run repeated the full interrupted upload, two owner resume
  commands, two cold Firefox downloads and deletion using the changes based
  directly on each project's `main`. Core `70430732` and Cloud `396d5d49`
  preserved the same journal, leases and ciphertext across restart. After
  deletion all three stores had zero leases, committed bytes and reservations.
  The public evidence archive SHA-256 is
  `82ee157d960cca4e2821d58984bfff46f0cab06fc46de29c591513f126709b40`.
  [Main-based native trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44416913278)
  · [Cloud change](https://github.com/VOLPAROSSA/volparossa-cloud/pull/26)
  · [Core integration](https://github.com/VOLPAROSSA/volparossa/pull/385)
  · [Original Core, browser and cleanup receipt](../development/evidence/cloud-owner-resume-44416913278/cloud-private-upload-smoke.json)
- **Image** restored a private album into a fresh Immich 3.2.4 instance on
  Image `ef9b2260` and upstream `db355f79`. An authenticated client uploaded
  and read an 8,516-byte PNG. With the server stopped, Image encrypted the
  logical PostgreSQL dump and media, retained the owner's key separately, and
  removed the original Docker project. The 51,283-byte ciphertext restored
  into an empty database and fresh media volume. A new owner login confirmed
  the album membership and all original image bytes. Anonymous access was
  denied and the owned networks, containers, volumes and scratch were removed.
  The producer passed the ciphertext locally in this run. An earlier fixture
  invocation stopped after PostgreSQL restore on an unsupported Compose flag.
  [Real Immich restoration](https://github.com/VOLPAROSSA/volparossa-image/actions/runs/44410004375)
  · [Earlier attempt](https://github.com/VOLPAROSSA/volparossa-image/actions/runs/44409707182)
  · [Separate owner-key support](https://github.com/VOLPAROSSA/volparossa-image/commit/0da0c35e9372a828553f376c3eb404a6081e0bb8)
  The subsequent joined trial used that same Immich release with Core
  `46f5c2c9` and Image `ce16debc`. The source project and original
  ciphertext were removed. With provider A offline, the two surviving peers
  supplied two cold restores of the same 51,283-byte encrypted snapshot.
  Empty PostgreSQL and a fresh Immich instance recovered the owner account,
  private album and all 8,516 original photo bytes. Anonymous access was
  denied. After deletion of eight copies all three providers reported zero
  usage. The VM, Docker resources and private scratch were removed.
  Reproduce by dispatching `alpha-topology.yml` on the tested Core source
  with `scenario=image-immich` and `image_revision=ce16debc9277bdf80fa76c373746e3d502fc96fb`.
  The published two-file ZIP SHA-256 is
  `f467c00dfa0aa8036e52106d85961c67dc530ba53c39ce4b8e7d71a619036478`.
  Mobile synchronization and availability of a live service without an
  owner-operated server remain open.
  [Joined trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44411540175)
  · [Application receipt](../development/evidence/immich-peer-44411540175/immich-restore-result.json)
  · [Storage receipt](../development/evidence/immich-peer-44411540175/image-topology-receipt.json)
  A separate trial on the main-based Core `b3496f1b` and Image `fdbe8187`
  repeated both peer restores and the fresh database, album and media recovery.
  Both receipts bind the same new 51,283-byte ciphertext. The owner recovered
  the original 8,516-byte picture and anonymous access was denied. All eight
  copies were deleted and all three stores returned to zero. A preceding
  attempt stopped while acquiring the pinned release, before it started Immich.
  [Main-based trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44418787447)
  · [Application receipt](../development/evidence/immich-peer-44418787447/immich-restore-result.json)
  · [Storage receipt](../development/evidence/immich-peer-44418787447/image-topology-receipt.json)
  · [Earlier acquisition failure](https://github.com/VOLPAROSSA/volparossa/actions/runs/44415319470)
- **Mail** now connects from the browser and lets the account owner recheck
  a reported import after an interrupted metadata lookup. Chromium 154 exercised
  its actual form with a synthetic JMAP fixture. It performed one upload, one
  import and two readbacks for the exact same message. The earlier browser code
  failed before issuing its first request. Fourteen connector tests and 25
  Python source checks passed locally.
  [Mail development source](https://github.com/VOLPAROSSA/volparossa-mail/commit/650e96a56a77e0300a5aae7d36fa5db9233ab201)
  Thunderbird 157.0 then exercised the actual add-on using an isolated profile
  and loopback JMAP fixture. The first metadata request returned HTTP 503.
  After the user selected **Check stored metadata again**, the second request
  for the same ID succeeded. The fixture saw exactly one 165-byte message
  upload and one import. It removed its profile and stopped all test processes.
  [Native Thunderbird receipt](https://github.com/VOLPAROSSA/volparossa-mail/blob/fb1ba939bbec2833580f6b98c0aa071c7ed95786/third_party/thunderbird-extension-smoke.json)
  A follow-up joined that native Thunderbird interface to Stalwart Community
  with SQLite. Stalwart committed one 313-byte message. The fixture replaced
  the first metadata response with HTTP 503 on its way to the browser. A user
  recheck confirmed the same message ID. An independent download of the stored
  MIME matched all 313 original bytes. Profile and server cleanup passed.
  [Joined real-mailbox receipt and reproduction](https://github.com/VOLPAROSSA/volparossa-mail/blob/350c050e5b59c5205af837137de48058fa1f087c/third_party/thunderbird-stalwart-extension-smoke.json)
  Thunderbird subsequently closed normally after the owner imported the message.
  The original server returned the message after the client exited. The trial then
  killed Stalwart, confirmed its listener stopped and reopened the same SQLite
  database. An incorrect password returned HTTP 401. The owner retrieved the
  original message ID and all 313 MIME bytes. The receipt records one upload,
  one import and two metadata reads after the first response was replaced by 503.
  [Mail integration](https://github.com/VOLPAROSSA/volparossa-mail/pull/15) · [Native client and server receipts](https://github.com/VOLPAROSSA/volparossa-mail/tree/4406e3772d22762cae5fcaca6b5ed7b4cc840214/third_party/thunderbird-stalwart-mailbox-crash-recovery)
- **Chat** now emits a receipt event once per distinct message timestamp
  within one incoming encrypted Signal receipt. Separate envelopes and linked
  devices keep separate events. Three synthetic cases exercised the method
  from the pinned desktop receiver. The app also passed its 42 Python and 14
  existing Node tests. Peer delivery and the full desktop session remain open.
  [Chat receiver and test](https://github.com/VOLPAROSSA/volparossa-chat/commit/20b028db922142ef9772983211350fb8f44d56e2)
- **Weather** compares IFS and AIFS 2 m temperature forecasts against supplied
  public station observations on matched runs, grids and observation times.
  The CLI reports signed and absolute error, coverage and exclusions. Its
  synthetic fixture scores two of three times. A separate archive comparison
  at Berlin-Tempelhof for 11 October found a provisional 11.6 °C station
  observation and 24-hour forecasts of 10.73 °C (IFS) and 12.07 °C (AIFS).
  Both forecasts used the same grid point, 7.55 km from the station. The two
  archived fields were retrieved retrospectively. A skill comparison requires
  a broader set of forecasts and independent observations.
  [Archived fields, timings and station evidence](https://github.com/VOLPAROSSA/volparossa-weather/blob/f2c48306eefea26428cf94e1b2d2c5a54014752c/third_party/ecmwf-dwd-temperature-comparison.json)
  The NOAA cancellation fixture also checks that a live decoder child is
  joined. All 207 Node tests passed on the combined branch.
  [Weather source and usage](https://github.com/VOLPAROSSA/volparossa-weather/tree/ddb534f36c88206b06bc9bd938160418bd8d64cf)
  The ordinary Weather verification CLI now accepts archived GRIB fields and
  supplied public observations. For that same 24-hour forecast, it paired
  four provisional observations from Berlin and Potsdam across three model
  grid cells. Each model decoded each occupied cell once. The saved report
  reproduced byte for byte from the cached fields, and 212 tests passed on
  Weather `f850f74f`. These observations cover one nominal hour.
  [Runnable archive example](https://github.com/VOLPAROSSA/volparossa-weather/tree/f850f74f7347d121f039115afb6e5fb1d43e12f5#score-cached-archive-fields-with-the-verification-cli)
  · [Four-station report](https://github.com/VOLPAROSSA/volparossa-weather/blob/f850f74f7347d121f039115afb6e5fb1d43e12f5/third_party/ecmwf-dwd-archive-report.json)
  Main also includes the pinned decoder rebuild. Core `c7d65a4b` and Weather
  `05a7350c` reproduced the 14 source-built payload files (93,841,627 bytes).
  A separate Debian 13 guest verified all eight offline ABI checks, including
  isolated relocation and both ends of the CCSDS test field. The 97 public
  evidence files and both guest cleanups were independently checked. This
  concerns the Linux decoder ABI. Mobile sensors and forecast accuracy have
  separate evidence.
  [Native trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44412679519)
  · [Main integration and archive digests](https://github.com/VOLPAROSSA/volparossa/pull/350)
  A separate Debian 13 guest ran the ordinary Core helper, agent and Weather
  bridge with an owner distinct from the cache provider. A signed ECMWF
  forecast for Berlin was read twice across a bridge restart. The first HTTP
  read after its original signed expiry returned 503, 50 ms past the deadline.
  The direct Core read also refused the expired product. The Weather client
  had only loopback and the guest had no network card. The guest removed the
  original plaintext, stopped both services and left its scratch directory empty.
  [Weather run](https://github.com/VOLPAROSSA/volparossa-weather/actions/runs/44427401562) · [Original expiry receipt](../development/evidence/weather-cache-expiry-44427401562/result.json)
- **Map** clears an expired positioning-quality result when the Android
  activity or its window regains focus, and when a new assessment is requested.
  Eight synthetic Android/JNI emulator cases passed on `249266a8`, including
  a real dialog dismissal. The fixture removed its Android state and accepted
  its host-configuration checkpoint. The raw route/DNS/firewall comparison
  returned false. Physical sensors and navigation remain unverified.
  [Android trial](https://github.com/VOLPAROSSA/volparossa-map/actions/runs/44369696420)
- **Bank** accepts a TEST budget and a dated synthetic portfolio snapshot with
  an explicit source. The offline CLI gives whole units per asset, spending
  within aggregate ownership limits and remaining TEST cash. Nine library and
  four CLI tests, formatting and strict Clippy passed locally.
  [Bank source and runnable example](https://github.com/VOLPAROSSA/volparossa-bank/tree/29e79f9b9c5b3e4a83a80672580ee1c18276e526)

  The subsequent Bank integration staged an owner-signed TEST transfer, used
  Core's actual ordered store to commit it, reopened the store, and replayed
  the same receipt after expiry. The 100 synthetic units were conserved as
  balances of 30 and 70. The normal hosted command and 28 tests passed.
  This fixture supplies the transaction order locally. Network consensus and
  real financial settlement remain open.
  [Hosted example](https://github.com/VOLPAROSSA/volparossa-bank/actions/runs/44413979688)
  · [Bank main integration](https://github.com/VOLPAROSSA/volparossa-bank/pull/13)

  Four validators with separate stores subsequently executed the Bank owner's
  original signed commands. They moved 70 of 100 TEST units once. After the
  signing seed was removed and a validator restarted, both original commands
  were executed again at block 24. The receipt sequences remained 1 and 2,
  balances were unchanged and all four validators converged at height 25.
  The trial covered 3–1 and 2–2 partitions. Cleanup removed the private keys
  and namespaces and reaped the processes. The host observer accepted the
  observed lifetime countdown. Its raw snapshots differed.
  [Four-validator run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44426288636) · [Original build, consensus and cleanup receipts](../development/evidence/bank-validators-44426288636)

### Bank owner cancellation

Core `3fb7e249` installed the Bank TEST authorizer from `a65eb8a3` for its
four-validator Debian 13 trial. The owner committed 70 of 100 TEST units and
reserved another 10. The signed cancellation released those 10 to the payer.
After the signing seed was removed and one validator restarted, the reopened
reservation, payment and cancellation ran again in block 25. All four stores
agreed at height 26. The balances remained 30 and 70 and the cancellation
kept receipt sequence 4.
[Validator receipt](../development/evidence/bank-validators-44564082860/attempt-2/transaction-abci-inner.json) · [Passing run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44564082860/attempts/2)

The first attempt failed the outer host check when finite IPv6 lifetimes
increased. The second attempt used the same source and guard. It observed
normal lifetime countdown, removed the private keys and owned namespaces,
and passed. Independent light-client finality remains open.
[First host receipt](../development/evidence/bank-validators-44564082860/attempt-1/transaction-abci-acceptance.json) · [First run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44564082860/attempts/1) · [Passing host receipt](../development/evidence/bank-validators-44564082860/attempt-2/transaction-abci-acceptance.json)

### Local planning and cooperative public document trials

The installed VSCodium editor showed the exact public source and obtained owner
approval to start the local OpenCode planner. On Core `33c56f6a` and Code
driver `b350bdd8`, an independent observer saw one worker with the pinned
Qwen weights in the planner's isolated network and confirmed that it ended.
The editor reported a model-task failure before it handed any task to a public
peer. The preceding run had observed zero model workers. The successful direct
editor-to-peer path has its own trial. [Local planner run and original reports](https://github.com/VOLPAROSSA/volparossa-code/actions/runs/45422052884) · [Preceding run](https://github.com/VOLPAROSSA/volparossa-code/actions/runs/45419279512) · [Direct editor path](https://github.com/VOLPAROSSA/volparossa-code/actions/runs/44561152211)

On Core `98da34a4`, the coordinator assembled a complete hierarchical answer
for the enrolled public document. The observer counted 23 workers, and 21 of
23 job handles had original terminal receipts. Two receipts remained
unconfirmed at expiry. The route sampler also failed its binding check.
Firefox reported unconfirmed cleanup, so the full scenario remains open.
The original archive SHA-256 is
`ea24f5856ff10dc2d130f6edecd97941e106d85174ce54d07bb0be9523e4f738`.
[Original topology run and reports](https://github.com/VOLPAROSSA/volparossa/actions/runs/45412759752)

## Native Firefox ordinary tabs

Core `50b92f8a` compiled Firefox 157.0.1 offline with Browser `c3311ebe`.
Both ordinary tabs verified the same 32 MiB body over two carrying MPTCP
subflows on distinct WireGuard paths. Releasing the first route at both ends
left the second transfer active. The origin observed the Exit address with no
proxy credentials. Firefox exited, its private profile was removed, the guest
network state matched and zero owned objects remained. Grant assignment in
this run used the privileged test driver. The preceding attempt stopped after
the first complete body.
[Passing build and KVM](https://github.com/VOLPAROSSA/volparossa/actions/runs/44434221054)
· [Both trials and original receipts](../applications/BROWSER_NETWORK.md#two-complete-native-firefox-navigations)

## Core project website — 2026-10-30

The bounded Golden Harbour introduction lives in `website/`, with an isolated
Python static build and project Pages artifact for `/volparossa/`. It imports
reviewed shared theme v1.0.3 from homepage commit `8114d966f3e9` and preserves
development/permission boundaries from Core source `edf569300acb`.
[Website verification](../../website/VERIFICATION.md) records responsive Chromium/
Firefox renders, accessibility, no-JavaScript behavior and performance results.
This work changes no runtime or project goal and supplies no new Core, DPS,
network, model or sensor acceptance evidence. Publication follows the existing
required PR gate and the separate scoped website deployment workflow.
The owner’s subsequent visual refinement restores the four concept scenes below
the unchanged hero and adds an accessible rotating nine-application strip,
excluding Bank/Citizen; [bounded website evidence](../../website/REFINEMENT-VERIFICATION.md)
records the responsive renders, original icons and interaction checks.
The final [Compute/satellite icon correction](../../website/ICON-VERIFICATION.md)
replaces malformed custom geometry while preserving the page composition.

## Development workflow — 2026-10-26

The remaining authored documentation has been reviewed across architecture,
network, services, development, privacy, applications and component references.
Repeated checklists and superseded trial narratives are consolidated; current
wire versions and runtime/installed-package claims are corrected against source
and existing evidence. Detailed records remain in the [documentation archive](../archive/README.md).
This documentation work changes no product behavior or runtime acceptance.

The complete requirements now live in one GOAL, with DPS as a shared service and
Studio/hosting among the applications. Duplicate goal/prompt and add-on requirement
files are removed; source records live in the archive. The revised development
policy replaces fixed model/effort/role assignments with
task-driven selection supported by the current client. Effective requirements and
workflow are streamlined; original requirement snapshots and the evidence ledger
remain byte-identical. Preservation/reference checks and independent scope review
cover this change, not new runtime acceptance. Only the literal-document Rust test
is removed; behavioral tests and production paths are unchanged.

## Owner-local speech recognition

On Core `003fea1d01611aaac097745fe30de1f850ad879d`, the Debian 13 runner executed
the offline transcription command using the pinned multilingual Whisper small model.
The bicycle and station recordings each contained eight reference words. Both had
zero word errors. The calls took 11,666 and 11,417 ms and reported peak RSS of
2,328,981,504 and 2,324,226,048 bytes, respectively. Both calls confirmed cleanup.
The same trial refused digital silence and joined a live worker after each of SIGINT
and SIGTERM. The reference and both original CLI results reproduce the scores.
[Original exported JSON](../development/evidence/speech-recognition-45427534478) ·
[Hosted run](https://github.com/VOLPAROSSA/volparossa/actions/runs/45427534478) ·
[2,199-byte speech archive, SHA-256 `0650f0a9…850f806`](https://github.com/VOLPAROSSA/volparossa/actions/runs/45427534478/artifacts/14937757204)

The earlier tiny-model run used the same synthetic samples and 25% per-clip threshold.
It scored four errors on the bicycle recording and one on the station recording.
Natural speech, additional languages and confidential remote execution need their
own observations. [Tiny-model run](https://github.com/VOLPAROSSA/volparossa/actions/runs/45425123392)

## Owner-local speech generation

The Debian 13 trial on Core `dc7c0849a4a6e0ffe6debbe94f407ad2c1707da2` ran
the owner-local synthesis CLI for two English phrases and one Dutch phrase.
The three marked mono 16 kHz WAV files had the exact PCM of the separately
generated eSpeak NG references. Generation took 49, 43 and 45 ms for bicycle,
station and Dutch, respectively. The test checked private file permissions,
synthetic marking and refusal to overwrite each output. The same guest passed
the two marked English files to Whisper small. Both had zero word errors in
eight words, with recognition times of 11,169 and 10,874 ms. The host verifier
bound each scored result to its marked input.
[Original CLI results, references and digests](../development/evidence/speech-synthesis-45508315595) ·
[Hosted trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/45508315595) ·
[3,168-byte original archive, SHA-256 `df6c3864…7b6ff0d`](https://github.com/VOLPAROSSA/volparossa/actions/runs/45508315595/artifacts/14975541644)

The prior trial on `5cc97bbb` stopped at the first bicycle synthesis when Core
could not confirm worker cleanup. It exported the independent references.
The later instrumentation records closed lifecycle facts if synthesis fails
again. The exact cause of the earlier refusal remains unresolved. Spoken
dialogue, real-time interruption and owner-authorized remote private speech
need separate trials. [Original failed job](https://github.com/VOLPAROSSA/volparossa/actions/runs/45506349600/job/138842451029) ·
[Original guest archive](https://github.com/VOLPAROSSA/volparossa/actions/runs/45506349600/artifacts/14974371326)

In a separate fixture, 16 repeated synthesis calls completed before the next
call returned a worker result and then refused cleanup during a process-stat
read. The typed receipt identifies the operation and classifies the I/O error
as `other`. It contains no numeric errno. The observer now treats only Linux
`ESRCH` on an already opened process-stat descriptor as disappearance of that
exact process. A deterministic check opens the descriptor before reaping the
child and reads it afterwards.
[Original failure receipt](../development/evidence/speech-stability-45512520095/speech-synthesis-smoke.json) ·
[Original 1,113-byte receipt archive](https://github.com/VOLPAROSSA/volparossa/actions/runs/45512520095/artifacts/14976838219)

On `862c5a68`, the deterministic procfs test passed in the Debian guest. All
32 repeated synthesis calls then completed, each returning the byte-identical
marked bicycle WAV in a new private file and confirming worker cleanup. The
three original PCM comparisons still passed. Each English recording had zero
word errors in eight words and the live SIGINT and SIGTERM checks passed.
The 32 calls share one guest and run consecutive, independent worker processes.
[Original receipts](../development/evidence/speech-stability-45515457352) ·
[Hosted run and deterministic test](https://github.com/VOLPAROSSA/volparossa/actions/runs/45515457352/job/138873602466) ·
[3,175-byte archive, SHA-256 `4756786b…eed75b9`](https://github.com/VOLPAROSSA/volparossa/actions/runs/45515457352/artifacts/14977514071)

## Protected Compute evidence

The public resident model completed two turns on `6ac9f2a8`, and PR332 merged
as `f355776a` with the same tree `a62dc47706d7b299fc59cf9652192cc5288c4340`.
The requester received `READY` and `4` in order, retained the session between
turns and removed each request’s files. At shutdown it reaped the child and
removed private session state. VM, tool and scratch cleanup all passed. The
corrupted image failed at `verity_read` before entrypoint invocation.
[Merge](https://github.com/VOLPAROSSA/volparossa/pull/332) · [Public trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/42145544662)

In a separate twelve-node guest on `d375bf79`, the requester selected two
MPTCP paths and received an authenticated refusal of its versioned
guest-key confirmation request. The provider reported that the protected
device was unavailable. No worker was admitted and no private input was
released. The network observer, host checkpoint and VM cleanup passed.
A positive hardware appraisal and a private inference result remain open.
[Protected-quote run](https://github.com/VOLPAROSSA/volparossa/actions/runs/44425796022) · [Original route and VM receipts](../development/evidence/protected-quote-44425796022)

The host configuration checkpoint accepted a change in IPv6 reference metadata.
The raw IPv6 route fingerprint changed. IPv4 routes, resolver configuration and
IPv6 non-reference-count fields matched. All eleven execution receipts were
verified in public artifact `13472243011`, SHA-256
`15663a652423a85056eb7879ff30edd7b66048d12f42af8a4681f039ebb6b6e5`.
Confidential execution, hardware attestation and independent guest-key origin
remain open.

The controller now stages the complete result in the private evidence directory.
After cleanup, it blocks its three cancellation signals, checks its deadline and
takes a pending-signal snapshot. A cancellation already handled or pending at
that snapshot prevents success. A later signal cannot reverse the decision.
An atomic link publishes the complete receipt only if the final name is unused.
Synthetic writer tests exercise these boundaries and preserve existing evidence.
The public inference result above belongs to its original revision.

A fresh public model trial on `82c3e068` exercised the result writer from
`88406999` with the accepted execution recipe restricted to its own branch.
Both requests returned their expected outputs, `READY` and `4`. The requester
retained the session between requests, then reaped the child and removed its
private state. The corrupted image failed `verity_read` before the entrypoint.
The VM, tools and scratch data were cleaned up. The host configuration check
passed with a raw difference in IPv6 reference metadata. The two source and
runtime artifacts were checked independently. The execution ZIP SHA-256 is
`9a16964f34facde0d3a4dd5e046eef7f119e935b030df06d1eeded48cbbd5f19`.
The trial used public inputs. Confidential hardware attestation and private
network inference remain open.
[Updated public model trial and receipts](https://github.com/VOLPAROSSA/volparossa/actions/runs/44383609439)

The resident workflow consolidates three historical wrappers. Source validation
passed 143 Rust tests, two documentation tests and 729 Python tests. For an
explicit public trial, use the reviewed commit on
`integration/resident-model-main-20261022`. Earlier host-check failures,
source-only runs and their exact revisions remain in the historical record.
[Workflow](../../.github/workflows/protected-resident-model.yml) · [Source checks](https://github.com/VOLPAROSSA/volparossa/actions/runs/42141349016) · [Prior evidence](https://github.com/VOLPAROSSA/volparossa/blob/f355776a9191ce5ade255cc299b765229e9f5e99/docs/IMPLEMENTATION_STATUS.md#protected-compute-evidence)

## Studio and shared hosting evidence

Paired actual [39869460125](https://github.com/VOLPAROSSA/volparossa/actions/runs/39869460125)
passes on Core `dfa6f3434bb9` and Studio `eaf9e336e003`: real editing and
37px styling/preview produce a 1,477-byte DownloadConnector ZIP; actual Core
packing/decoding verifies four assets, lengths, hashes and edited HTML/CSS.
Packing again into existing output is rejected. In-memory model serialization
preserves edits; saved-project reload is not proved. Scoped browser/server and
temporary-output cleanup pass, without a complete host-absence audit.
Studio PR2 merges as `bb89a781d56f` with the exact tested Studio tree;
Core PR330 merges as `18b96ff3ab50`, with separate combined-tree checks.

Expected-publisher guard PR337, source `35c9209b280d`, merges as
`b15559129bc5`. Quality 39865075626 and CodeQL pass its source: signer pin
mismatch is rejected before manifest/cache/signing/contribution side effects.
CLI peer receipts are simulated, not independent hosting. Full native review,
bounded export preparation, identity/revision authority, independently retained
hosting, shared AI and all fifteen Studio acceptance cases remain open.
The pinned publication route currently builds vectors and reads Storage assets
before calling the connector; preparation must be bounded before that seam.

PR340 adds optional expected-input SHA-256 binding over a bounded owned,
zeroizing snapshot, publishing the same captured bytes and rejecting before
credential/cache/signing/IPC effects; omission preserves streaming behavior.
Initial Quality 39873065947 fails Clippy on test binding names; correction
`4c0e11a2b349`, tree `6802c497e899`, only renames that binding. This prerequisite
does not establish native review authority or hosting.

The subsequent local-viewer fixture uses Core PR342 `c815483c48e5` and Studio PR4
`65ab59b81b3c`, with an explicitly mocked local named transfer into actual
`content site open`; it is not independent peer hosting. Recorded actual
39875855784 fails `viewer-runtime/exit_nonzero`: editor/export and Core viewer
compilation pass, owned groups drain and temporary outputs are removed, but
no successful viewer, child-control or independent-browser result follows.
Its reviewed bounded diagnostic follow-up pairs Core `81ecc1a79561` with Studio
`164e08dfa487`; 13 inert diagnostic tests pass. Run
[39877380401](https://github.com/VOLPAROSSA/volparossa/actions/runs/39877380401)
is now verified completed/failed at that Core SHA in dependency acquisition/Studio
fixture compilation; the actual viewer/browser step is skipped. These metadata
localize that follow-up's reached step, not the earlier viewer failure's cause.

[Studio evidence, failed trials and source bindings](https://github.com/VOLPAROSSA/volparossa/blob/89d3aea585ed8a1e4d7db3beac76846d3d3e2dc1/docs/IMPLEMENTATION_STATUS.md#studiohosting-scope-and-preserved-work--2026-10-22)
and the [PR343 supplement](../archive/integration-evidence-pr343-20261023.patch.txt)
retain artifacts, hashes and exact source/tree bindings without becoming routine
startup context.

## Decentralized positioning system — 2026-10-21

Core DPS service PR299, dormant-daemon proof PR305 and quality-only C ABI PR314
are integrated. Envelope 2 / DPS schema 1 uses field 64, preserving Storage's
46–49 / 34–37 assignments. The 36-byte quality ABI accepts canonical bounded
protobuf, returns no coordinates and grants no sensor/application authority.
Synthetic daemon execution, joined normal shutdown and bounded unchanged host
observations are proved, not hardware positioning or crash/restart recovery.

Map actual 39844370003 at `1546bf3ada1c` passes eight actual Android/JNI cases,
offline rebuild, owned cleanup and cancellation controls. The completed-emulator
configuration checkpoint is accepted; raw aggregate
`host_routes_dns_firewall_unchanged=false` is retained. The runner is
`7.0.0-1017-azure`, so the separately researched 6.17 profile remains unexercised.
Vendor patch lineage, physical positioning, sensors, main navigation and
application identity/permission authority remain unproved. The fixture stack
enters Map main as `ae7a5ccdbd14`, documentation as `8a227709e99f`.
Preserve unpublished Map `feature/native-traffic-lifecycle` at `ca7a4e59a057`.

[DPS/Map history](https://github.com/VOLPAROSSA/volparossa/blob/89d3aea585ed8a1e4d7db3beac76846d3d3e2dc1/docs/IMPLEMENTATION_STATUS.md#decentralized-positioning-system--2026-10-21)
and the [service contract](../services/DPS.md) retain research and acceptance detail.

## Map, Weather and application evidence

On Core `8ca8522c` and Map `f965604d`, an independent provider delivered all 325 signed bytes to the Linux Map adapter. After disconnect, the owner reopened the same bytes with zero peer traffic. One second after signed expiry, the adapter refused a new handoff. The host snapshots matched. The road graph in this trial was synthetic. In a separate Android 35 emulator, two cold launches of the original Organic Maps app calculated walking routes of 390 m and 490 m using the Monaco map package in airplane mode. The subsequent desktop trial used a separately seeded signed feed on the real Monaco graph. The joined mobile path remains open. [Peer traffic trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44438057954) · [Organic Maps trial](https://github.com/VOLPAROSSA/volparossa-map/actions/runs/44444481182)

Two cold Drizz.li builds produced identical bytes for all 97 tracked files. In the browser trial, the expired ECMWF publication returned HTTP 503. Drizz.li then displayed 9 °C from signed revision 2. Overmorrow passed all 24 Flutter tests in three independent release builds. All 64 output files matched in relative path, mode and content, totalling 24,608,666 bytes. Physical devices and iOS remain open. [Drizz.li build comparison](https://github.com/VOLPAROSSA/volparossa-weather/pull/41) · [Forecast refresh](https://github.com/VOLPAROSSA/volparossa-weather/actions/runs/44445914018) · [Overmorrow comparison](https://github.com/VOLPAROSSA/volparossa-weather/pull/44) · [Third build](https://github.com/VOLPAROSSA/volparossa-weather/actions/runs/44447940253)

The original Silex dashboard ran in Chrome against its Rust server. The operator created, renamed and duplicated a project. After restarting the server and browser, the dashboard listed both projects and the operator deleted them. A separate build produced the native 34,281,248-byte Silex executable. Native WebView execution and publication authorization remain open. [Dashboard trial](https://github.com/VOLPAROSSA/volparossa-studio/actions/runs/44445227423) · [Native build](https://github.com/VOLPAROSSA/volparossa-studio/actions/runs/44444745137)

Signal Desktop processed delivery receipts for two simulated encrypted peers. After reopening its SQLCipher database, three intended receipts still showed delivered, the cross-recipient control still showed sent, and the four message IDs matched. In a separate Citizen trial, the upstream Belenios verifier and public replay checked the encrypted ballots, decryption and totals for three fictional referenda. Four yes votes among six eligible residents adopted the proposal, four no votes rejected it, and three yes with one abstention left it undecided. [Native Signal run](https://github.com/VOLPAROSSA/volparossa-chat/actions/runs/44435698764) · [Offline Belenios run](https://github.com/VOLPAROSSA/volparossa-citizen/actions/runs/44434956603)

Signal Desktop exported a 198,352-byte encrypted backup. When two of three Storage providers went offline, two of four fragments remained readable and the owner received no partial output. After one provider returned, the owner recovered all four fragments and imported the original backup in Signal. All three providers reported zero remaining usage after cleanup. [Native Signal and Storage trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44444982433)

With Thunderbird closed, the owner’s Stalwart server accepted a second message over local SMTP. It rejected an unknown local recipient and external forwarding. After Stalwart restarted on the same SQLite database, the owner recovered both the original import and the delivered message, including its stored transport headers. This exercised an isolated loopback mail server. [Source-bound Thunderbird and Stalwart receipts](https://github.com/VOLPAROSSA/volparossa-mail/tree/5bb90ec3be8c168fd58a19e2d03f626f6560d96b/third_party/thunderbird-stalwart-owner-smtp)

## Paired Mail delivery

Core `21306a7c` repeated the protected delivery with the runtime from Mail
`de661d61`. Separate sender and recipient agents took turns offline. Two
providers confirmed 91,992 encrypted bytes, and Stalwart returned all 90,139
original message bytes. Both providers signed the import acknowledgements;
the next fetch returned zero messages. Cleanup left zero owned objects and the
host snapshots matched. The ten Mail client files used in the trial, Node and
the native Signal module match the files in the Mail `0.1.7-4` Debian package
byte for byte. The topology trial ran the delivery adapter with a separate
Stalwart fixture.
[Protected Mail report and raw evidence](https://github.com/VOLPAROSSA/volparossa/actions/runs/47179643313/attempts/1)

On Core `d272a11b` and Mail `30cc423a`, the sender and recipient used separate Core agents, control sockets and network namespaces. While the recipient was offline, both custodians accepted 91,992 encrypted bytes. With the sender offline and one custodian restarted, Stalwart imported all 90,139 original MIME bytes. Both custodians signed the acknowledgements after import. The next fetch returned zero messages. Enrollment, send and receive completed 2, 2 and 7 Exit MPTCP/TLS exchanges respectively. All nine captures recorded zero direct client–Exit packets and zero packet-socket drops. Cleanup left zero owned objects and the host snapshots matched. The fixture kept both clients isolated from direct Exit routes. [Original guest report](../development/evidence/paired-mail-peers-45424248328/paired-mail-peers-smoke.json) · [Hosted topology trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/45424248328)

The 36-file ZIP measured 35,643 bytes with SHA-256 `0352630c680dd0ae2482bb074d2207b6fc8a8b8db86bfc89c832b008c196ee4c`. Its original 143,213-byte guest report has SHA-256 `986038d2481659d78a781fa4e73fb88bb0109439e6983cab92412107e22181ac`. The preceding guest on `ec90f352` also completed delivery, but its 143,265-byte report exceeded the original 131,072-byte export limit. [Original ZIP](https://github.com/VOLPAROSSA/volparossa/actions/runs/45424248328/artifacts/14937032554) · [Earlier export failure](https://github.com/VOLPAROSSA/volparossa/actions/runs/45417945039)

On Core `b9c01e97` and Mail `30cc423a`, the paired sender and receiver used separate application processes behind one Core client. Two providers confirmed custody of the encrypted message. After the sender profile was removed and one provider reopened its store, the owner retrieved the message over a fresh protected route. Stalwart returned all 90,139 original MIME bytes before either provider acknowledged import. The next fetch was empty. The sender and receiver phases recorded six and seven Exit MPTCP flows respectively. The guest host snapshots matched and cleanup left zero owned objects. [Protected route and application receipt](../development/evidence/paired-mail-44553382181/paired-mail-smoke.json) · [Hosted topology trial](https://github.com/VOLPAROSSA/volparossa/actions/runs/44553382181)

In the earlier local-provider trial on Mail `30cc423a`, Stalwart restarted after losing its import reply. The retry recovered the same 429-byte message, and a fresh Thunderbird profile opened it over implicit TLS. On Mail `94f3162d`, the sending Thunderbird profile submitted both a saved draft and a newly composed message. The recipient opened them in its Inbox. Automatic pickup later delivered a third message after reconnection. [Original import and recovery receipt](../development/evidence/mail-owner-44547309790/peer-mail.json) · [Sender and receiver trial](https://github.com/VOLPAROSSA/volparossa-mail/actions/runs/44562762968)

## Latest completed integration evidence

- **Code:** actual 38824828727 on Code `fd4ff9688c58` / Core `7d0f9f0b492c`
  completes two reads, approved edit/test, independent verification and scoped
  cleanup with real native model output. Code PR11 is integrated. Core PR277
  separately integrates its native-only backend; that main composition has no
  new model trial. General coding quality/performance, native editor and
  protected peer execution remain open.
- **Weather/cache:** Drizz.li 38228710535 and Overmorrow 38241212407 prove actual
  protected acquisition and initial/refresh UI behavior. Installed Android
  38717988016 passes actual app-triggered delivery, cache refresh and
  background/resume on Core `aac5be7f` / Weather `3b90442a`. The separate offline Debian trial 44427401562 now covers real cache expiry.
  Physical devices, iOS and full source/feature coverage remain open.
- **Transactions:** actual 37669796654 on `2ea504e399eb` passes four-validator
  TEST conservation/conflict, 3–1/2–2 partitions, rejoin and committed-retry
  replay. Raw parent snapshots differ; the separately bounded expiry-countdown
  observer accepts the represented changes, not continuous unchanged-host
  proof. Full distributed finality/Byzantine/pre-commit crash coverage, external
  settlement and complete Bank functionality remain open.

These results remain bound to their actual source and scenario.
[Earlier completed integration details](https://github.com/VOLPAROSSA/volparossa/blob/89d3aea585ed8a1e4d7db3beac76846d3d3e2dc1/docs/IMPLEMENTATION_STATUS.md#latest-completed-integration-evidence)
and [Transaction evidence](https://github.com/VOLPAROSSA/volparossa/blob/89d3aea585ed8a1e4d7db3beac76846d3d3e2dc1/docs/IMPLEMENTATION_STATUS.md#bank-and-transaction-layer-implementation)
include independent review, resource limits, artifacts and unresolved cases.
