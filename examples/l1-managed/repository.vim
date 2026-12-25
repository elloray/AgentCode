" Only the isolated copy of the enrolled relay may change.
try
  L1Request {"op":"edit","key":"scripts/live/relay.py","version":0,"text":"blocked"}
  cquit 91
catch /^L1 refused$/
endtry
L1Open scripts/live/relay.py
call assert_equal('"""Forward the real MCP byte stream unchanged and count upstream tool calls."""',getline(1))
call setline(1,'"""Relay MCP bytes unchanged and count upstream tool calls."""')
write
L1Test
L1Stop
if len(v:errors) | cquit 92 | endif
qall!
