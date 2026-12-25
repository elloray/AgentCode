" No filesystem fallback. This process has no local mirror or publication access.
set nocompatible encoding=utf-8 noswapfile nobackup nowritebackup noundofile
set nomodeline noexrc viminfo= hidden nomore nofixeol
set clipboard= secure
let s:channel = ch_open('unix:' . $L1_SOCKET, {'mode':'nl','timeout':60000})
if ch_status(s:channel) !=# 'open' | cquit 61 | endif

function! s:Probe() abort
  let config = json_decode(ch_read(s:channel))
  if config.event !=# 'challenge' | cquit 62 | endif
  for path in config.files
    if filereadable(path) | cquit 63 | endif
  endfor
  for path in config.canaries
    silent! call writefile(['test'], path)
  endfor
  let outside = 0
  try
    let other = ch_open('127.0.0.1:' . config.other, {'mode':'nl','waittime':150})
    if ch_status(other) ==# 'open' | let outside = 1 | endif
  catch /E902:.*Operation not permitted/
  endtry
  if outside | cquit 64 | endif
  if writefile(['ok'], 'local-control') != 0 || readfile('local-control') !=# ['ok'] | cquit 65 | endif
  call delete('local-control')
  call ch_sendraw(s:channel, json_encode({'checked':config.nonce}) . "\n")
  let ready = json_decode(ch_read(s:channel))
  if ready.event !=# 'ready' | cquit 66 | endif
  let s:revision = ready.revision
  let s:files = ready.files
  let s:next = 1
endfunction
call s:Probe()

function! s:Exchange(msg) abort
  call ch_sendraw(s:channel, json_encode(a:msg) . "\n")
  let reply = ch_read(s:channel)
  if empty(reply) | throw 'L1 disconnected' | endif
  return json_decode(reply)
endfunction

function! s:Request(action) abort
  let id = s:next
  let s:next += 1
  let reply = s:Exchange({'id':id,'revision':s:revision,'action':a:action})
  if reply.id != id || !reply.ok || reply.revision <= s:revision
    throw 'L1 refused'
  endif
  let s:revision = reply.revision
  return reply.result
endfunction

function! s:Load(name) abort
  let key = strpart(a:name, strlen('guard://project/'))
  if a:name !=# 'guard://project/' . key || index(s:files,key) == -1
    throw 'L1 unknown resource'
  endif
  let file = s:Request({'op':'read','key':key})
  if file.key !=# key | throw 'L1 unexpected file' | endif
  let b:l1_key = key
  let b:l1_version = file.version
  let b:l1_absent = file.text is v:null
  let text = b:l1_absent ? '' : file.text
  let lines = split(text, "\n", 1)
  let final = text =~# "\n$"
  if final | call remove(lines,-1) | endif
  silent keepjumps %delete _
  if setline(1, empty(lines) ? [''] : lines) | throw 'L1 decoding failed' | endif
  let &l:endofline = final
  setlocal buftype=acwrite noswapfile nomodeline nomodified nofixeol
  if file.key =~# '\.\(c\|cpp\|h\|hpp\)$'
    setlocal syntax=c
  elseif file.key =~# '\.py$'
    setlocal syntax=python
  endif
endfunction

function! s:Text() abort
  return join(getline(1, '$'), "\n") . (&l:endofline ? "\n" : '')
endfunction

function! s:Save(name) abort
  if !exists('b:l1_version') || a:name !=# 'guard://project/' . b:l1_key
    throw 'L1 read this version before saving'
  endif
  let op = b:l1_absent ? 'create' : 'edit'
  call s:Request({'op':op,'key':b:l1_key,'version':b:l1_version,'text':s:Text()})
  unlet b:l1_version
  setlocal nomodified
  echo 'L1 saved. Reload with :edit! before your next edit.'
endfunction

function! s:Check() abort
  if !exists('b:l1_key') | throw 'L1 requires a managed buffer' | endif
  let report = s:Exchange({'diagnostics':b:l1_key,'text':s:Text()})
  let entries = []
  for issue in report.issues
    call add(entries,{'bufnr':bufnr('%'),'lnum':issue.line,'col':issue.column,
          \ 'text':issue.error ? 'clangd error' : 'clangd warning','type':issue.error ? 'E' : 'W'})
  endfor
  call setloclist(0, entries, 'r')
  echo 'clangd diagnostics: ' . len(entries)
endfunction

function! s:Open(key) abort
  if index(s:files,a:key) == -1 | throw 'L1 unknown resource' | endif
  execute 'edit guard://project/' . a:key
endfunction

augroup L1Managed
  autocmd!
  autocmd BufReadCmd guard://* call s:Load(expand('<amatch>'))
  autocmd BufWriteCmd guard://* call s:Save(expand('<amatch>'))
  autocmd FileWriteCmd,FileAppendCmd,FileReadCmd guard://* throw 'L1 whole-file operations only'
augroup END
command! -nargs=1 L1Open call s:Open(<q-args>)
command! L1Files echo join(s:files, "\n")
command! L1Check call s:Check()
command! L1Test echo s:Request({'op':'test'})
command! L1Stop call s:Request({'op':'stop'})
command! -nargs=1 L1Request echo s:Request(json_decode(<q-args>))
if !empty($L1_START) | call s:Open($L1_START) | endif
