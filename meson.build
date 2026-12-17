project('injector', 'c',
  version : '1.0',
  default_options : ['warning_level=2', 'werror=true', 'strip=true', 'buildtype=release', 'b_pie=true'])

libvmi = dependency('libvmi')
libxc = dependency('xencontrol')
libxl = dependency('xenlight')

add_project_arguments('-Wno-address-of-packed-member', language: 'c')
# canaries
add_project_arguments('-fstack-protector-strong', language: 'c')
# fortify
add_project_arguments('-D_FORTIFY_SOURCE=2', language: 'c')
# full RELRO
add_project_link_arguments('-Wl,-z,relro,-z,now', language: 'c')

executable('injector',
           'injector/main.c',
           'injector/private.c',
           'injector/forkvm.c',
           'injector/signal.c',
           'injector/vmi.c',
           dependencies : [ libxc, libxl, libvmi ],
           install : true)
