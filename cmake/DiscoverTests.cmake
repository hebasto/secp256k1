# TODO: rework/remove once test discovery is implemented upstream:
# https://gitlab.kitware.com/cmake/cmake/-/issues/26920
function(discover_tests)
  set(options "")
  set(oneValueArgs COMMAND DISCOVERY_MATCH TEST_NAME)
  set(multiValueArgs DISCOVERY_ARGS TEST_ARGS TEST_PROPERTIES)
  cmake_parse_arguments(PARSE_ARGV 0 arg "${options}" "${oneValueArgs}" "${multiValueArgs}")

  set(target ${arg_COMMAND})
  set(file_base ${CMAKE_CURRENT_BINARY_DIR}/${target})
  set(include_file ${file_base}_include.cmake)

  set(properties_content)
  list(LENGTH arg_TEST_PROPERTIES properties_len)
  if(properties_len GREATER "0")
    set(properties_content "      set_tests_properties(\"\${test_name}\" PROPERTIES\n")
    math(EXPR num_properties "${properties_len} / 2")
    foreach(i RANGE 0 ${num_properties} 2)
      math(EXPR value_index "${i} + 1")
      list(GET arg_TEST_PROPERTIES ${i} name)
      list(GET arg_TEST_PROPERTIES ${value_index} value)
      string(APPEND properties_content "        \"${name}\" \"${value}\"\n")
    endforeach()
    string(APPEND properties_content "      )\n")
  endif()

  string(CONCAT include_content
    "set(runner   [[$<TARGET_FILE:${target}>]])\n"
    "set(launcher [[$<TARGET_PROPERTY:${target},TEST_LAUNCHER>]])\n"
    "set(emulator [[$<$<BOOL:${CMAKE_CROSSCOMPILING}>:$<TARGET_PROPERTY:${target},CROSSCOMPILING_EMULATOR>>]])\n"
    "\n"
    "execute_process(\n"
    "  COMMAND \${launcher} \${emulator} \${runner} ${arg_DISCOVERY_ARGS}\n"
    "  OUTPUT_VARIABLE output OUTPUT_STRIP_TRAILING_WHITESPACE\n"
    "  ERROR_VARIABLE  output ERROR_STRIP_TRAILING_WHITESPACE\n"
    "  RESULT_VARIABLE result\n"
    ")\n"
    "\n"
    "if(NOT result EQUAL 0)\n"
    "  add_test([[${target}_DISCOVERY_FAILURE]] \${launcher} \${emulator} \${runner} ${arg_DISCOVERY_ARGS})\n"
    "else()\n"
    "  string(REPLACE \"\\n\" \";\" lines \"\${output}\")\n"
    "  foreach(line IN LISTS lines)\n"
    "    if(line MATCHES [=[${arg_DISCOVERY_MATCH}]=])\n"
    "      string(REGEX REPLACE [=[${arg_DISCOVERY_MATCH}]=] [=[${arg_TEST_NAME}]=] test_name \"\${line}\")\n"
    "      string(REGEX REPLACE [=[${arg_DISCOVERY_MATCH}]=] [=[${arg_TEST_ARGS}]=] test_args \"\${line}\")\n"
    "      add_test(\"\${test_name}\" \${launcher} \${emulator} \${runner} \${test_args})\n"
    ${properties_content}
    "    endif()\n"
    "  endforeach()\n"
    "endif()\n"
  )

  get_property(is_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
  if(is_multi_config)
    file(GENERATE
      OUTPUT ${file_base}_include-$<CONFIG>.cmake
      CONTENT "${include_content}"
    )
    file(WRITE ${include_file}
      "include(\"${file_base}_include-\${CTEST_CONFIGURATION_TYPE}.cmake\")"
    )
  else()
    file(GENERATE
      OUTPUT ${include_file}
      CONTENT "${include_content}"
    )
  endif()

  set_property(DIRECTORY APPEND PROPERTY TEST_INCLUDE_FILES ${include_file})
endfunction()
