local device_lib = require "st.device"

return function(device)
  -- LAN devices also name their hub as parent_device_id. Only the SDK's
  -- network type distinguishes an Edge child from the LAN bridge itself.
  if device.network_type ~= nil then
    return device_lib.NETWORK_TYPE_CHILD ~= nil
        and device.network_type == device_lib.NETWORK_TYPE_CHILD
  end
  return device.type == "EDGE_CHILD"
end
