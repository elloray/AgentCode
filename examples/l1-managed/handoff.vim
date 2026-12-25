" No inherited read capability when Codex gives control to this editor.
try
  L1Request {"op":"edit","key":"src/add.py","version":0,"text":"blocked"}
  cquit 81
catch /^L1 refused$/
endtry
L1Open src/add.py
call assert_equal('    return a - b',getline(2))
call setline(2,'    return a + b')
write
L1Test
L1Stop
if len(v:errors) | cquit 82 | endif
qall!
