-- Bounded scratch for pure computations during one actor dispatch. This never
-- replaces a storage read, freshness check, or consumable authority check.
local cache = {}
local scopes = setmetatable({}, {__mode = "k"})
local retained = setmetatable({}, {__mode = "k"})

-- Only immutable results of pure functions survive consecutive READY input
-- dispatches for this actor. Every key still includes the complete input bytes.
-- Storage reads, proof consumption, clocks and live validator admission are not wrapped.
function cache.run_owned(owner, reuse, callback, ...)
  local thread = coroutine.running()
  if scopes[thread] then return pcall(callback, ...) end
  -- Numeric entries are LRU items; index zero holds the total byte budget.
  local scope = reuse and retained[owner] or {[0] = 0}
  retained[owner] = nil
  scopes[thread] = scope
  local results = table.pack(pcall(callback, ...))
  scopes[thread] = nil
  if reuse and results[1] and results[2] then
    local count = 0
    for _ in pairs(retained) do count = count + 1 end
    -- At most two idle actor caches (512 KiB total input/result bytes).
    if count >= 2 then retained = setmetatable({}, {__mode = "k"}) end
    retained[owner] = scope
  end
  return table.unpack(results, 1, results.n)
end

function cache.run(callback, ...)
  return cache.run_owned({}, false, callback, ...)
end

function cache.wrap(callback, make_key, snapshot, same)
  local namespace = {}
  return function(...)
    local scope = scopes[coroutine.running()]
    if not scope then return callback(...) end
    -- An owned, bounded input copy can avoid rebuilding the same string key.
    -- Compare every field; never use caller table identity as authority.
    local arguments = snapshot and table.pack(...)
    if arguments then
      for index, saved in ipairs(scope) do
        if saved[1] == namespace and saved[5] and same(arguments, saved[5]) then
          table.remove(scope, index)
          table.insert(scope, 1, saved)
          return table.unpack(saved[3], 1, saved[3].n)
        end
      end
    end
    local keyed, key = pcall(make_key, ...)
    if not keyed or type(key) ~= "string" or #key > 65536 then
      return callback(...)
    end
    -- At most 64 entries, most recently used first. Frequently reused
    -- validators stay near the front without a second index or stale buckets.
    -- Entry: namespace, exact key, results, charged bytes, optional input copy.
    for index, saved in ipairs(scope) do
      if saved[1] == namespace and saved[2] == key then
        table.remove(scope, index)
        table.insert(scope, 1, saved)
        return table.unpack(saved[3], 1, saved[3].n)
      end
    end
    local copied = arguments and snapshot(arguments)
    local results = table.pack(callback(...))
    local result = results[1]
    -- Never cache mutable return values or failures. Returned tuples contain
    -- only an immutable success value and, optionally, an explicit nil.
    if results.n <= 2 and results[2] == nil
        and (result == true or type(result) == "string" and #result <= 256) then
      -- Keep one complete representation: an owned input copy when available,
      -- otherwise its encoded key. Retaining both wastes the bounded budget
      -- and evicts repeatedly used proof/capsule computations under load.
      local bytes = #key
          + (type(result) == "string" and #result or 1)
      -- Continuous telemetry has unique frame digests. An append-only cache
      -- fills once and can then never retain a new, repeatedly checked capsule
      -- or validator input. Keep the same hard limits while replacing cold
      -- computations; complete input bytes and fresh authority reads remain
      -- mandatory for every call.
      while #scope >= 64 or scope[0] + bytes > 262144 do
        -- Every admitted item fits the byte cap by itself, so an eviction
        -- request always has at least one existing entry.
        scope[0] = scope[0] - table.remove(scope)[4]
      end
      table.insert(scope, 1, {namespace, not copied and key, results, bytes, copied})
      scope[0] = scope[0] + bytes
    end
    return table.unpack(results, 1, results.n)
  end
end

return cache
