local json = require "st.json"
local envelope_json = require "envelope_json"

local wire = {}

local function encode_length(length)
  return string.char(
    math.floor(length / 16777216) % 256,
    math.floor(length / 65536) % 256,
    math.floor(length / 256) % 256,
    length % 256
  )
end

local function decode_length(header)
  local first, second, third, fourth = string.byte(header, 1, 4)
  return first * 16777216 + second * 65536 + third * 256 + fourth
end

local function receive_exact(socket, count)
  local data, err, partial = socket:receive(count)
  data = data or partial
  if data and #data == count then return data end
  local chunks = {data}
  local received = data and #data or 0
  if err and received < count then return nil, err end
  while received < count do
    data, err, partial = socket:receive(count - received)
    data = data or partial
    if data and #data > 0 then
      chunks[#chunks + 1] = data
      received = received + #data
    end
    if err and received < count then
      return nil, err
    end
  end
  return table.concat(chunks)
end

-- Runtime hands these immutable bytes to the protocol owner for one decode.
function wire.receive_body(socket, maximum)
  local header, header_err = receive_exact(socket, 4)
  if not header then
    return nil, header_err
  end
  local length = decode_length(header)
  if length < 2 or length > maximum then
    return nil, "frame_size_out_of_bounds"
  end
  local body, body_err = receive_exact(socket, length)
  if not body then
    return nil, body_err
  end
  return body
end

-- Legacy/offline callers still need a decoded result.
function wire.receive(socket, maximum)
  local body, body_err = wire.receive_body(socket, maximum)
  if not body then return nil, body_err end
  if #body == 27 and body:sub(1, 4) == "RLA1" then
    return {registration_configuration = true}, nil, body
  end
  if #body == 32 and body:sub(1, 4) == "RLQ1" then return {}, nil, body end
  local ok, decoded = pcall(json.decode, body)
  if not ok then
    return nil, "invalid_json"
  end
  return decoded, nil, body
end

function wire.encode_body(message, maximum)
  return envelope_json.encode(message, json, maximum)
end

function wire.decode_body(body, maximum)
  if type(body) ~= "string" or #body < 2 or #body > maximum then
    return nil, "frame_size_out_of_bounds"
  end
  local ok, decoded = pcall(json.decode, body)
  if not ok or type(decoded) ~= "table" then return nil, "invalid_json" end
  return decoded
end

function wire.send_body(socket, body, maximum)
  if type(body) ~= "string" or #body < 2 or #body > maximum then
    return nil, "frame_size_out_of_bounds"
  end
  local framed = encode_length(#body) .. body
  local sent, err = socket:send(framed)
  if not sent then
    return nil, err
  end
  if sent ~= #framed then
    return nil, "short_write"
  end
  return true
end


function wire.send(socket, message, maximum)
  local body, encode_err = wire.encode_body(message, maximum)
  if not body then return nil, encode_err end
  return wire.send_body(socket, body, maximum)
end

return wire
