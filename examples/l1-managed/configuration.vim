" The test changes only the imported copy. Host checks the full expected bytes.
try
  L1Request {"op":"edit","key":"sdk/typescript/tsconfig.json","version":0,"text":"blocked"}
  cquit 93
catch /^L1 refused$/
endtry
L1Open sdk/typescript/tsconfig.json
call assert_equal('    "strict": true,',getline(6))
call append(6,'    "noFallthroughCasesInSwitch": true,')
write
L1Test
L1Stop
if len(v:errors) | cquit 94 | endif
qall!
