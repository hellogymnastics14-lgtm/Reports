local __SUPERBIA_SCRIPT_URL = "https://superbia.yoshihide.dpdns.org/script?v=1798560567020"
local source = game:HttpGet(__SUPERBIA_SCRIPT_URL)
local chunk, err = loadstring(source)
if not chunk then
    error(err)
end
chunk()