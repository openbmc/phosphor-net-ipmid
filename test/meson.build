gtest_dep = dependency('gtest', main: true, disabler: true, required: false)
gmock_dep = dependency('gmock', disabler: true, required: false)
if not gtest_dep.found() or not gmock_dep.found()
    gtest_proj = import('cmake').subproject('googletest', required: false)
    if gtest_proj.found()
        gtest_dep = declare_dependency(
            dependencies: [
                dependency('threads'),
                gtest_proj.dependency('gtest'),
                gtest_proj.dependency('gtest_main'),
            ],
        )
        gmock_dep = gtest_proj.dependency('gmock')
    else
        assert(
            not get_option('tests').enabled(),
            'Googletest is required if tests are enabled',
        )
    endif
endif

test_sources = ['../integrity_algo.cpp', '../crypt_algo.cpp']

tests = ['cipher.cpp', 'rakp12.cpp']

foreach t : tests
    test(
        t,
        executable(
            t.underscorify(),
            t,
            test_sources,
            include_directories: ['..'],
            dependencies: [
                gmock_dep,
                gtest_dep,
                ipmid_dep,
                libcrypto_dep,
                phosphor_logging_dep,
            ],
        ),
        workdir: meson.current_source_dir(),
    )
endforeach

message_parsers_test = executable(
    'message_parsers',
    ['message_parsers.cpp', '../message_parsers.cpp'],
    include_directories: ['..'],
    # The user and channel layers are built with undefined symbols that
    # main.cpp provides in the daemon. Their headers are installed, but
    # linking the libraries into this test would leave them unresolved.
    dependencies: [
        gmock_dep,
        gtest_dep,
        ipmid_dep,
        sdbusplus_dep,
        phosphor_dbus_interfaces_dep,
        phosphor_logging_dep,
        libsystemd_dep,
        libcrypto_dep,
    ],
)

test(
    'message_parsers',
    message_parsers_test,
    workdir: meson.current_source_dir(),
)
