-- Atomic token bucket. KEYS[1] = bucket key, ARGV[1] = capacity, ARGV[2] = refill tokens per second.
-- Uses Redis server time so every app instance shares one clock.
-- Returns {allowed (1|0), retry_after_seconds}.
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill = tonumber(ARGV[2])

local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1]) or capacity
local ts = tonumber(data[2]) or now_ms

local elapsed = math.max(0, now_ms - ts) / 1000
tokens = math.min(capacity, tokens + elapsed * refill)

local allowed = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
end

redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(now_ms))
-- Expire once a full refill would have happened anyway, so idle keys do not pile up.
redis.call('PEXPIRE', key, math.ceil(capacity / refill * 1000) + 1000)

local retry_after = 0
if allowed == 0 then
  retry_after = math.ceil((1 - tokens) / refill)
end
return {allowed, retry_after}
