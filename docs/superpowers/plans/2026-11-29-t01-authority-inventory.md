# T01 authority inventory and decision

Story 1.1 · Refs #150 and #563 · Baseline fa0ada60

## Decision

Retain V1 grants, human gates and human signatures with their current meanings. Place standing policy, issuer trust and revocation under operator control. Derive a short-lived grant for one operation, principal and target. The consumer obtains the actual target and current parent independently. A local decision never becomes an external approval. Reuse existing stores, gate transitions and publication identities.

## Inventory

| Path and consumer | Check today | T01 work |
| --- | --- | --- |
| Core human_gates.py → state.py and _policy_legacy.py | Route-bound decision flags and gate status; explicit live-paid gate. Ordinary production/external-write flags alone do not block operations | Keep human-only decisions; identify routine gate transitions eligible for a derived grant |
| Core grant_authoring.py → local grant consumers | Route owner, operation, repository, target, validity and revision bindings | Preserve existing local grants and exact resource checks |
| Factory owner_autonomy.py → OwnerRuntime.admit | Rechecks status, expiry, revocation, activation context and allowed action. Decision explicitly has no external authority | Introduce a separate V2 derivation path; retain the existing V1 ceiling |
| Factory access_authority.py → authorize | _release_binding checks source:release, destination and all recipients; _queue_cut revalidates before effect | Bind the V2 parent to these existing checks and preserve recipient filtering |
| Public Trust CI public_merge.py → execute and reconcile | Current public owner signature and producer evidence; snapshot, commit_once and lookup form an AtomicBackend protocol. Test backends implement commit_once; live writer qualification is outstanding | Bind V2 authorization to the actual operation; re-evaluate before publication and on resume |
| Private Trust CI policy.py, signing.py, api.py → store.py | Operator policy selects approval scopes; API checks signed approvals before recording | Define a distinct machine child under external standing policy. Preserve human approval rules |
| Private runner.py → worker execution, publication and attestation recovery | Verifies existing attestation against the job; normal execution separately checks stored approvals | Require fresh parent and exact job at each V2 consumer. Retain V1 replay behavior |

The old private candidate referenced in #150 has no active consumer. Signature verification alone cannot satisfy this ADR. Decide the envelope implementation after the positive private consumer test exists. No private deployment or key access is needed for the inventory.

### Consumer boundaries

The following source and test references describe existing V1 behavior. UNKNOWN marks a proposed V2 obligation without a demonstrated runtime failure.

| Consumer / entrypoint | Доверенный источник полномочий сегодня | Actual resource / audience и проверка перед эффектом | Replay / release сегодня | Существующая регрессия | Пробел описи / статус поведения |
| --- | --- | --- | --- | --- | --- |
| [Core read: hook.main][C1] → [read_protection_reason][C1a] | Политика сессии и разрешённого effective root; доверенно загруженный hook | Фактические cwd/путь; смена или вложенность root не снимает session secret protection; degraded-путь отдельно | Каждый вызов проверяется; разрешённый child-script не получает произвольные права родителя | [nested root][R1], [child secret identity][R1a] | Runtime gap **UNKNOWN** |
| [Core shell: evaluate_pre_tool][C2] → [legacy evaluator][C2a] | Текущий intent/stop/route, provenance инструмента, существующие exact grants и human gates | Разобранные operation/resource каждого эффекта; actual branch/repository/API target; неоднозначные и составные записи не покрывает первый grant | SHA/tree/expiry binding; повторный вызов проходит проверки снова. Это не универсальная гарантия «один эффект» | [второй чужой write][R2], [expired exact grant][R2a] | V2 planned; runtime gap **UNKNOWN** |
| [Core Agent / spawn_agent][C3] | Active route, allowed_agents, назначенный write owner, состояние активных writers | Фактическая роль запуска; чужая роль и второй writer отклоняются | Это контроль запуска/роли; checkpoint или V2 child authority отдельно не доказаны | [selected writer / чужая роль][R3], [второй writer той же роли][R3a] | Runtime gap **UNKNOWN** |
| [Protected write: apply_manifest][C4] | Mandatory route и exact protected-path grant на каждый файл | Canonical path, expected SHA, отсутствие symlink/secret/Git metadata; вся пачка проверяется до первой записи | Expected SHA повторно проверяется перед replace; есть rollback. Durable внешняя квитанция здесь не заявлена | [неполный набор grants][R4], [stale SHA без мутации][R4a] | V2 planned; runtime gap **UNKNOWN** |
| [Optional MCP: Runtime.current / attest_tool][C5] → [call][C5a] | Текущая активация и owned bytes, task/owner/epoch, профиль и фактический native port | Выбранные server/tool/credential scope и execution admission; identity проверяется до вызова | Canonical execution registry/intent; отзыв после результата подавляет release reply | [actual port][R5], [отзыв перед release][R5a], [registry replay][R5b] | Текущий профиль не доказывает произвольный HTTP/OAuth; runtime gap **UNKNOWN** |
| [Jira normalize/read/write][C6] → [Effects.intent/apply/reconcile][C6a] | Capability manifest, access port, текущий runtime и operation identity | Вложенные executeRead/executeWrite распаковываются; exact site/project/resource; admit_result для чтения, authorize_release перед emit; closure отдельно | Один существующий intent; unknown не переотправляется, reconciliation сохраняет внешние изменения | [dispatcher scope][R6a], [unknown write][R6], [новый attempt — прежний intent][R6b] | V2 planned; live qualification **UNKNOWN** |
| [Factory API: Authenticator][C7] → [AccessAuthority session][C7a] | Bearer → доверенный Actor; protected source channel использует свежую AccessSession, а не caller labels | Endpoint scope; актуальные credential generation, membership и source scope; static V1 Actor не открывает protected source channel | Аутентификация/refresh не являются effect receipt; авторизация следующих фаз остаётся у consumer | [нет нужного scope][R7], [membership отозван][R7a], [static V1 отказ][R7b] | V2 planned; runtime gap **UNKNOWN** |
| [FactoryService / admit_result][C8] → [lease heartbeat/release][C8a] | Actor scopes/repositories, worker identity, server task и LeaseGrant | Реальная repository из server task, owner, task/run/fence/packet; проверка перед вызовом store | Existing store fencing/idempotency; это не перенос authority из local OwnerRuntime decision | [scope/repository до store][R8], [чужой worker][R8a], [fenced phase][R8b] | Real DB fence здесь повторно не квалифицирован; runtime gap **UNKNOWN** |
| [Native access: read/prepare/admit][C9] → [release/dispatch][C9c] | Живая session, зарегистрированный reader/source/destination, task fence и source custody | Actual source version/bytes/custody и task bindings повторно проверяются; destination/audience через существующий release cut | [Consume-once и исходный deadline][C9a]; unknown не обновляет stage. [Resume/child по умолчанию запрещены][C9b] | [source refresh перед claim][R9], [release once][R9a], [unknown stage][R9d], [unsupported resume/child][R9b] | V2 planned; unsupported resume — не обход; иной runtime gap **UNKNOWN** |
| [Retirement operator][C10] / [authority update][C10a] | Живой operator с factory:access-admin | Для retirement — tenant/project/repository metadata; для update — expected revision и операторская публикация | Существующие retirement/update механизмы; read/release grant не заменяет admin authority | [operator/current revision update][R10]; отдельная retirement regression в этом ограниченном дополнении **не сопоставлена** | Добавить admin consumer; retirement coverage и runtime gap **UNKNOWN**, не считать тест отсутствующим |
| [Public check publisher: publish][C11] | Operator enablement, BoundPublicVerifier, bounded publication port и scoped App token | Exact repository/head/check publisher; verifier перед созданием и положительной публикацией; наблюдения имеют deadline/budget | PublicationJournal, readback и lookup; unknown create не даёт второй POST; смена HEAD запрещает success | [scoped publication][R11], [lost create reply][R11a], [HEAD изменился][R11b] | Отдельная строка от public_merge. V2 parent integration planned; model tests не равны live qualification; runtime gap **UNKNOWN** |
| [Public producer dispatcher: request_producer][C12] | Default-off protected-host dispatch role; зарегистрированные checker/workflow/runner pins | Actual PR/head/base и точный runner repo/workflow/ref; отдельный Actions-write token и ограниченный port | Durable reserve_dispatch до token/POST; active/previous/unknown generation не запускается повторно | [pending до dispatch][R12], [prior не повторяется][R12a], [foreign workflow запрещён][R12b] | Отдельный внешний consumer; права publisher не являются Actions-write. V2 planned; runtime gap **UNKNOWN** |

[C1]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/hooks/pre_tool_use.py#L1137-L1212
[C1a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/getzilla/policy.py#L44-L66
[R1]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_read_authority.py#L65-L81
[R1a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_read_authority.py#L128-L156
[C2]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/getzilla/policy.py#L147-L242
[C2a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/getzilla/_policy_legacy.py#L3788-L3871
[R2]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_policy_compound_writes.py#L85-L92
[R2a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_approval_resources.py#L310-L317
[C3]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/getzilla/_policy_legacy.py#L3891-L3910
[R3]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_policy.py#L264-L272
[R3a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_policy.py#L292-L300
[C4]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/getzilla/protected_write.py#L114-L218
[R4]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_protected_write.py#L112-L136
[R4a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_protected_write.py#L138-L156
[C5]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/optional-modules/mcp-jira/0.1.0/runtime.py#L76-L146
[C5a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/optional-modules/mcp-jira/0.1.0/runtime.py#L169-L218
[R5]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_optional_mcp.py#L267-L276
[R5a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_optional_mcp.py#L295-L307
[R5b]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_optional_mcp.py#L398-L407
[C6]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/optional-modules/mcp-jira/0.1.0/jira.py#L10-L57
[C6a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/optional-modules/mcp-jira/0.1.0/effects.py#L42-L142
[R6a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_optional_mcp.py#L497-L509
[R6]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_optional_mcp.py#L471-L484
[R6b]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_optional_mcp.py#L486-L495
[C7]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/src/getzilla_factory/api.py#L69-L114
[C7a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/src/getzilla_factory/access_authority.py#L323-L393
[R7]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_access_authority.py#L126-L137
[R7a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_access_authority.py#L61-L75
[R7b]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_access_authority.py#L430-L441
[C8]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/src/getzilla_factory/service.py#L117-L156
[C8a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/src/getzilla_factory/service.py#L951-L986
[R8]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_service.py#L95-L103
[R8a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_service.py#L172-L204
[R8b]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_service.py#L264-L296
[C9]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/src/getzilla_factory/native_access.py#L95-L188
[C9c]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/src/getzilla_factory/access_release.py#L596-L687
[C9a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/getzilla/native_access.py#L435-L464
[C9b]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/.getzilla/getzilla/native_access.py#L165-L170
[R9]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_native_access.py#L169-L181
[R9a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_native_access.py#L202-L217
[R9d]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_native_access.py#L298-L309
[R9b]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/tests/test_native_access.py#L194-L198
[C10]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/src/getzilla_factory/retrieval_retention.py#L29-L43
[C10a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/src/getzilla_factory/access_authority.py#L456-L475
[R10]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/factory/tests/test_access_authority.py#L408-L428
[C11]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/trust-ci/src/adaptive_trust_ci/public_publisher.py#L465-L551
[R11]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/trust-ci/tests/test_public_publisher.py#L417-L426
[R11a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/trust-ci/tests/test_public_publisher.py#L442-L447
[R11b]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/trust-ci/tests/test_public_publisher.py#L479-L487
[C12]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/trust-ci/src/adaptive_trust_ci/public_dispatch.py#L24-L156
[R12]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/trust-ci/tests/test_public_dispatch.py#L59-L83
[R12a]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/trust-ci/tests/test_public_dispatch.py#L85-L96
[R12b]: https://github.com/Dimkox/Getzilla/blob/dd5d7cd608d6bfb7e25a0dcc4330308e1489595a/trust-ci/tests/test_public_dispatch.py#L118-L130

Recovery may observe an existing durable receipt after an uncertain response. Sending another write requires its own current authorization. Releasing the recovered result still requires the applicable read and audience checks.

## RED contracts and delivery sequence

1. Factory: a policy permitting one routine action produces an exact, bounded child for that action. Reject revoked or expired parents, foreign targets, stale observations and indeterminate policy state. Preserve local-only V1 decisions.
2. Public: pass the child through the actual operation, re-evaluate on resume, and reconcile a lost response using the existing receipt. Repeated delivery must produce one effect.
3. Private: a valid machine delegation permits one routine job within operator policy. A child cannot satisfy an explicitly human scope. Recheck on worker execution, positive publication and replay. Qualify on the real private target only after D4.
4. Core: use existing transition and grant consumers for routine grants. Preserve production, secret and security approval boundaries. Recheck at the point of use for direct and nested actions.
5. Measure existing and new paths with identical fixtures. Record median and tail latency, call count and parent refreshes separately from network and queue time.

## Baseline cost

On a local synthetic Factory fixture, OwnerRuntime.admit for local_test took 141.1 microseconds per call (median of five batches of 100 after activation). This includes a fresh V1 status check. Added V2 overhead and live-target latency remain unmeasured.

Reproduction on Linux with CPython 3.12.14, using the fixture and production sources at 9d636886. From the repository root run the following offline measurement. It times only the V1 admission call after activation, with a warm filesystem and fixed policy time. One admission calls status once.

```bash
PYTHONPATH=.:factory/src python3 - <<'PYTHON'
from statistics import median, quantiles
from time import perf_counter_ns
from factory.tests.test_owner_autonomy import NOW, OwnerAutonomyTests

fixture = OwnerAutonomyTests()
fixture.setUp()
try:
    args = fixture.policy, fixture.case, fixture.context
    assert fixture.store.activate(*args, now=NOW)["allowed"]
    samples = []
    for batch in range(5):
        times = []
        for _ in range(100):
            start = perf_counter_ns()
            decision = fixture.store.admit(*args, "local_test", now=NOW)
            times.append((perf_counter_ns() - start) / 1000)
            assert decision["allowed"] and not decision["external_authority"]
        samples.extend(times)
        print(f"batch mean {sum(times)/len(times):.2f} us")
    print(f"per call median {median(samples):.2f}, inclusive p95 {quantiles(samples,n=100,method='inclusive')[94]:.2f} us")
finally:
    fixture.doCleanups()
PYTHON
```

Observed means for five consecutive batches of 100 calls (µs): 126.41, 133.13, 185.26, 160.22, 127.11. Across the 500 individual calls, median 114.31 µs and inclusive p95 269.96 µs. Activation, network, queue time and V2 parent refresh are outside the timed operation.
