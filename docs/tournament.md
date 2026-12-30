# Контракт турнирного режима (`room_policy::tournament`)

Модуль `multiplayer_client::room_policy::tournament` определяет переиспользуемый
серверный контракт маршрутизации и верификации для турнирных матчей.

> **Статус:** только публичный контракт SDK и модульные тесты. Продуктовый запуск
> турниров (rollout) в этом изменении не выполняется; обычные unranked и ranked
> режимы `RoomPolicyEngine::new` не изменены.

## Политика маршрутизации (`RoomPolicyEngine::tournament`)

Конструктор `RoomPolicyEngine::tournament(count, mode)` создаёт движок политики
для турнирного матча с жёсткими инвариантами:

- принудительная политика `RoomPolicy::ServerOnly` (локальная и эффективная);
- выбор **только** аутентифицированного и доступного кандидата `CandidateKind::Arena`;
- запрет `CandidateKind::Relay`, `CandidateKind::Lan` и `CandidateKind::WanWebRtc`;
- запрет direct signaling (`SignalingGrant` и `signaling_allowed()` всегда завершаются ошибкой);
- запрет понижения политики участниками (`MemberPolicy` с `DirectOnly` или `Auto`
  возвращает `PolicyError::TournamentDowngradeForbidden`);
- запрет снятия ранга (`set_ranked(false, generation)` возвращает
  `PolicyError::TournamentDowngradeForbidden`);
- запрет клиентской выдачи наград (`set_rewards(true, generation)` возвращает
  `PolicyError::TournamentAwardServerOnly`);
- при потере или недоступности маршрута Arena fallback на peer или Relay не выполняется
  (движок завершается с `PolicyError::NoPermittedRoute`).

Функция `verify_tournament_route(engine, expected_mode, expected_generation)` проверяет
все перечисленные инварианты маршрута и поколения до и во время матча.

## Режимы проверки (`TournamentMode`)

| Режим | Назначение | Доверенный серверный callback |
| --- | --- | --- |
| `TournamentMode::Checkpoints` | Сервер независимо проверяет периодические контрольные точки и финальную контрольную точку | `CheckpointVerifier<P, R>` |
| `TournamentMode::FullSimulation` | Сервер исполняет каждый упорядоченный тик по входам игроков и игнорирует клиентские состояния | `SimulationSolver<I, S, R>` |

## Публичный API

- **Идентичность и конфигурация:**
  - `MatchIdentity::new(tournament_id, match_id, seat_count, generation)` — привязка к
    турниру, матчу, числу мест (`2..=8`) и поколению (`generation >= 1`).
  - `TournamentConfig` — режим, верхний предел тиков `max_tick`, максимальный разрыв
    `max_tick_gap`, время старта `started_at_ms`, общий дедлайн `match_deadline_ms` и
    таймаут прогресса `progress_timeout_ms`.
- **Состояние и ошибки:**
  - `TournamentPhase<R>` — `Active`, `Finalized(R)`, `Failed(TournamentError)`.
  - `TournamentError` — единый набор fail-closed ошибок конфигурации, идентичности,
    поколения, режима, маршрута/потери сервера, тиков, дедлайна и валидации.
- **Режим `Checkpoints`:**
  - `CheckpointSubmission<P>` — конверт контрольной точки без клиентского булевого
    вердикта и без клиентского результата.
  - `VerificationOutcome` (`Verified`, `Missing`, `Rejected`) и
    `FinalVerification<R>` (`Verified(R)`, `Missing`, `Rejected`).
  - `CheckpointVerifier<P, R>` — `verify_checkpoint` и `verify_final`.
  - `CheckpointSession<P, R, V>` — `new`, `submit_checkpoint`, `submit_final`,
    `check_deadline`, `next_deadline_ms`, `on_server_lost`, `sync_policy`, `result`.
- **Режим `FullSimulation`:**
  - `TickInput<I>` — упорядоченный вход участника на будущий тик без клиентского состояния.
  - `StepOutcome<S>` (`Advanced(S)`, `Missing`, `Failed`) и `ClientStateDisposition::Ignored`.
  - `SimulationSolver<I, S, R>` — `step_tick` и `finalize`.
  - `FullSimulationSession<I, S, R, V>` — `new`, `submit_input`, `advance_to`,
    `finalize`, `ignore_client_state`, `check_deadline`, `next_deadline_ms`,
    `on_server_lost`, `sync_policy`, `state`, `result`.

## Ограничения и гарантии fail-closed

1. **Без поллинга:** обе машины состояний событийные. Хост получает точный одноразовый
   дедлайн через `next_deadline_ms()` и вызывает `check_deadline(now_ms)` при срабатывании
   таймера. После финализации или отказа `next_deadline_ms()` возвращает `None`.
2. **Монотонность и ограниченные разрывы:**
   - тики строго возрастают (`tick > last_tick`, тик `0` отклоняется);
   - разрыв между контрольными точками или шаг `advance_to` / опережение входа ограничены
     `1..=max_tick_gap`, что не позволяет обойти периодическую проверку или пропустить тики;
   - превышение `max_tick` переводит сессию в терминальное состояние `Failed(TickLimitExceeded)`.
3. **Идентичность и поколение:** несовпадающие `tournament_id`, `match_id`, `generation`
   или выход `seat >= seat_count` отклоняются без изменения состояния матча.
4. **Нет клиентского вердикта и фальшивых результатов:**
   - входные структуры не содержат булевых флагов валидности или результата от клиента;
   - `result()` возвращает `None` до успешного `verify_final` / `finalize` на сервере;
   - при `Missing`, `Rejected`, `Failed`, истечении дедлайна или потере сервера сессия
     навсегда переходит в `TournamentPhase::Failed(_)` и никогда не выдаёт результат.
5. **Границы ответственности:** транспорт, аутентификация билетов Arena, хранение и
   начисление турнирных наград остаются на стороне авторитетного сервера/хоста и не
   входят в этот модуль.
