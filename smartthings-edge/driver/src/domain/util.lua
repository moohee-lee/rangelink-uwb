local util = {}

function util.is_integer(value)
  return type(value) == "number" and value == math.floor(value)
end

function util.is_finite_number(value)
  return type(value) == "number" and value == value and value ~= math.huge and value ~= -math.huge
end

function util.is_nonempty_string(value, maximum)
  return type(value) == "string" and #value > 0 and #value <= maximum
end

function util.scalar_equal(left, right)
  if type(left) ~= type(right) then
    return false
  end
  if type(left) ~= "table" then
    return left == right
  end
  for key, value in pairs(left) do
    if type(value) == "table" or right[key] ~= value then
      return false
    end
  end
  for key, value in pairs(right) do
    if type(value) == "table" or left[key] ~= value then
      return false
    end
  end
  return true
end

function util.shallow_copy(source)
  local copy = {}
  for key, value in pairs(source or {}) do
    copy[key] = value
  end
  return copy
end

return util
