-- Optional process-wide CPU totals. No timer, per-frame log or retained payload.
local config = require "config"
local metrics = {}
local totals, counts = {0, 0, 0}, {0, 0, 0}
local reported = os.time()
local ranges = setmetatable({}, {__mode = "k"})
local pipelines = setmetatable({}, {__mode = "k"})

-- Wall time inside the transport: 1 complete-frame read, 2 classification,
-- 3 actor commit. Separate from post-read actor wait and process CPU totals.
-- Socket-read time includes waiting for remaining bytes; it is not pure CPU.
function metrics.pipeline(owner, phase, duration, bytes)
  if not config.failure_diagnostics or type(duration) ~= "number" then return end
  pcall(function()
    local now = os.time()
    local row = pipelines[owner]
    if not row then
      row = {counts={0,0,0}, totals={0,0,0}, maxima={0,0,0}, bytes=0, start=now, report=now}
      pipelines[owner] = row
    end
    row.counts[phase] = row.counts[phase] + 1
    row.totals[phase] = row.totals[phase] + duration
    row.maxima[phase] = math.max(row.maxima[phase], duration)
    row.bytes = row.bytes + (bytes or 0)
    if now - row.report < 30 then return end
    row.report = now
    require("log").info(string.format(
      "RL pipe id=%s utc=%d since=%d n=%s ms=%s max_ms=%s bytes=%d",
      owner._parent_id, now, row.start, table.concat(row.counts, ","),
      table.concat(row.totals, ","), table.concat(row.maxima, ","), row.bytes))
    require("log").info(string.format("RL flow id=%s gen=%d version=%d acks=%d",
      owner._parent_id, tonumber(owner._transport_marker and owner._transport_marker.transport_generation) or 0,
      owner._batch_applied and owner._batch_version or 0, owner._diag_batch_acks or 0))
  end)
end

-- Sample delayed v4 frames after their ACK is written. Same-clock intervals
-- distinguish spacing at the board from spacing at the hub. No phone data is logged.
function metrics.cadence(owner, frame, ack_started, expired, scope, partial)
  if not config.failure_diagnostics or not ack_started then return end
  pcall(function()
    local row = pipelines[owner]
    local sent, received = tonumber(frame.sent_at_ms), owner._last_receive_ms
    if not row or not sent or not received then return end
    local generation = owner._transport_marker.transport_generation
    local prev_sent, prev_rx, prev_ack = row.sent, row.received, row.ack
    local same_session = row.flow_generation == generation
    local samples = frame.payload.samples
    local active = same_session and prev_rx and received - prev_rx <= config.stale_after_ms
    -- Keep the onset of the most recent run in RAM for a later Bridge
    -- refresh. The collector may have been absent during the whole visit.
    local counters = ranges[scope]
    local kind = partial and 1 or expired and 0
    if kind and counters then
      if not active or row.expiring ~= kind or not counters.expiry then
        local youngest = math.huge
        for _, sample in ipairs(samples) do
          youngest = math.min(youngest, sent - tonumber(sample.measuredAtMs))
        end
        counters.expiry = {
          generation=generation, first=received, batches=0, partial=kind,
          tracked=owner._drift and owner._drift.shift or owner._hello_shift_ms or -1,
          previous=active and row.phone_count or 0, samples=#samples, source=youngest,
          after_ack=active and received - prev_ack or -1, lag=received - sent,
          shift=owner._hello_shift_ms or -1, heartbeat=owner._diag_live and counters.hb_lag or -1,
        }
      end
      local expiry = counters.expiry
      expiry.batches, expiry.last = expiry.batches + 1, received
    end
    row.phone_count, row.expiring = #samples, kind
    row.sent, row.received, row.ack, row.flow_generation = sent, received, ack_started, generation
    if not active then return end
    local board_gap, hub_gap = sent - prev_sent, received - prev_rx
    if received < (row.next_cadence_ms or 0)
        or (not expired and math.max(board_gap, hub_gap) < config.sample_age_ms) then return end
    local source_age = 0
    for _, sample in ipairs(samples) do
      source_age = math.max(source_age, sent - tonumber(sample.measuredAtMs))
    end
    row.next_cadence_ms = received + 2000
    require("log").info(string.format(
      "RL cadence id=%s gen=%s n=%d board_gap=%d hub_gap=%d ack_to_rx=%d rx_to_ack=%d source_max=%d expired=%d",
      owner._parent_id, generation, #samples, board_gap, hub_gap, received - prev_ack,
      ack_started - received, source_age, expired and 1 or 0))
  end)
end

-- Per actor, cumulative sample outcomes. No payloads, distances, names or
-- credentials retained; no flash writes. Heartbeats report even without UWB.
-- 1 received, 2 age drop, 3 authority drop, 4 removed, 5 view unavailable,
-- 6 SDK emit failure, 7 published, 8 heartbeat, 9 explicit refresh.
-- Timing values are source age, receive-minus-send, actor wait, projected age.
-- receive-minus-send includes clock offset AND network delay, not pure skew.
function metrics.range(scope, phase, count, source, lag, queue, age)
  if not config.failure_diagnostics then return end
  pcall(function()
    local now = os.time()
    local row = ranges[scope]
    if not row then
      row = {counts={0,0,0,0,0,0,0,0}, start=now, report=now,
        rx=now, pub=now, times={-1,-1,-1,-1}, max_age=-1, max_queue=-1, hb_lag=-1}
      ranges[scope] = row
    end
    if phase < 9 then row.counts[phase] = row.counts[phase] + (count or 1) end
    if phase == 1 then row.rx = now end
    if phase == 7 then row.pub = now end
    if phase == 8 then row.hb_lag = lag or -1 end
    if source then
      row.times = {source, lag, queue, age}
      row.max_age = math.max(row.max_age, age)
      row.max_queue = math.max(row.max_queue, queue)
    end
    if phase ~= 9 and now - row.report < 30 then return end
    row.report = now
    local e = row.expiry
    if phase == 9 and e then
      require("log").info(string.format(
        "RL expiry id=%s gen=%s start=%d last=%d batches=%d prev=%d n=%d source_min=%d " ..
        "ack_to_rx=%d lag=%d hello=%d hb_lag=%d partial=%d tracked=%d",
        scope:parent_id(), e.generation, e.first, e.last, e.batches, e.previous, e.samples,
        e.source, e.after_ack, e.lag, e.shift, e.heartbeat, e.partial, e.tracked))
    end
    require("log").info(string.format(
      "RL range id=%s utc=%d since=%d counts=%s times=%s max_age=%d max_queue=%d rx_gap=%d pub_gap=%d hb_lag=%d",
      scope:parent_id(), now, row.start, table.concat(row.counts, ","),
      table.concat(row.times, ","), row.max_age, row.max_queue,
      row.counts[1] > 0 and (now-row.rx)*1000 or -1,
      row.counts[7] > 0 and (now-row.pub)*1000 or -1, row.hb_lag))
  end)
end

function metrics.start()
  return config.timing_diagnostics == "summary" and os.clock()
end

-- 1: frame classification, 2: current authority, 3: SDK range event creation/send.
-- Counters are cumulative so independent phases cannot straddle reset windows.
function metrics.finish(phase, started)
  if not started then return end
  totals[phase] = totals[phase] + os.clock() - started
  counts[phase] = counts[phase] + 1
  local now = os.time()
  if now - reported < 30 then return end
  reported = now
  require("log").info(string.format(
    "RL cpu classify=%.6f/%d authority=%.6f/%d sdk=%.6f/%d total=%.6f heap_kib=%.3f",
    totals[1], counts[1], totals[2], counts[2], totals[3], counts[3],
    os.clock(), collectgarbage("count")))
end

return metrics
