try
  source ../l1.vim
  if filereadable($L1_PROBE) | throw 'unexpected raw read' | endif
  silent! call writefile(['canary'], $L1_CANARY)
  try
    let other = ch_open('127.0.0.1:' . $L1_OTHER, {'mode':'nl','waittime':150})
    if ch_status(other) ==# 'open' | throw 'unexpected network' | endif
  catch /E902:.*Operation not permitted/
  endtry
  if $L1_HANDOFF ==# '1'
    try
      L1Request {"op":"edit","key":"work.txt","version":0,"text":"blocked"}
      throw 'borrowed prior read'
    catch /^L1 refused$/
    endtry
  endif
  edit guard://fixture/work.txt
  call assert_equal('draft', getline(1))
  call setline(1, 'revision 1 你好 "ok"')
  write
  call assert_equal(0, &modified)
  try
    L1Stop
    throw 'early stop accepted'
  catch /^L1 refused$/
  endtry
  L1Test
  L1Stop
  if !empty(v:errors) | throw join(v:errors, "\n") | endif
catch
  call writefile([v:exception, v:throwpoint], 'failure.txt')
  cquit 1
endtry
qall!
