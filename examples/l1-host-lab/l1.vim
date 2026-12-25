" Disposable UTF-8 work.txt demonstration. No local mirror, no file fallback.
set nocompatible encoding=utf-8 noswapfile nobackup nowritebackup noundofile
set nomodeline noexrc viminfo= hidden
let s:channel = ch_open('unix:' . $L1_SOCKET, {'mode':'nl','timeout':8000})
if ch_status(s:channel) !=# 'open' | throw 'cannot connect to L1' | endif
let s:revision = json_decode(ch_read(s:channel)).revision

function! s:Request(action) abort
  let msg = json_encode({'revision':s:revision,'action':a:action})
  call ch_sendraw(s:channel, msg . "\n")
  let reply = json_decode(ch_read(s:channel))
  if !reply.ok || reply.revision != s:revision + 1
    throw 'L1 refused'
  endif
  let s:revision = reply.revision
  return reply.result
endfunction

function! s:Load() abort
  if expand('<amatch>') !=# 'guard://fixture/work.txt' | throw 'unknown resource ' . expand('<amatch>') . ' vs ' . expand('<afile>') | endif
  let file = s:Request({'op':'read','key':'work.txt'})
  let b:version = file.version
  let b:key = file.key
  call setline(1, split(file.text, "\n"))
  setlocal buftype=acwrite noswapfile nomodeline nomodified
endfunction

function! s:Save() abort
  if expand('<amatch>') !=# 'guard://fixture/work.txt' || !exists('b:version')
    throw 'no fresh read'
  endif
  let next = join(getline(1, '$'), "\n") . "\n"
  call s:Request({'op':'edit','key':b:key,'version':b:version,'text':next})
  unlet b:version
  setlocal nomodified
endfunction

augroup L1
  autocmd!
  autocmd BufReadCmd guard://* call s:Load()
  autocmd BufWriteCmd guard://* call s:Save()
augroup END
command! -nargs=1 L1Request call s:Request(json_decode(<q-args>))
command! L1Test call s:Request({'op':'test'})
command! L1Stop call s:Request({'op':'stop'})
