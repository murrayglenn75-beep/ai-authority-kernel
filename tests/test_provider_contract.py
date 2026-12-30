import unittest
from aak.provider_contract import (
    ProviderContractError, require_tool_invocation, normalize_token_usage, should_retry
)

class ProviderContractTests(unittest.TestCase):
    def test_required_tool_absent_fails_closed(self):
        for response in ({}, {"choices":[{"message":{"content":"done"}}]}, {"output":[{"type":"message"}]}):
            with self.subTest(response=response), self.assertRaises(ProviderContractError):
                require_tool_invocation(response)

    def test_chat_completions_tool_call(self):
        require_tool_invocation({"choices":[{"message":{"tool_calls":[{"function":{"name":"read_file"}}]}}]})

    def test_responses_tool_call(self):
        require_tool_invocation({"output":[{"type":"function_call","name":"read_file"}]})

    def test_duplicate_cache_alias_not_double_counted(self):
        actual = normalize_token_usage({"prompt_tokens":4096,
            "prompt_tokens_details":{"cached_tokens":3072},
            "prompt_cache_hit_tokens":3072,"completion_tokens":120})
        self.assertEqual((actual.input_tokens,actual.cached_input_tokens,actual.output_tokens),(4096,3072,120))

    def test_invalid_cached_tokens_rejected(self):
        for value in (4097,-1,True,"3072"):
            with self.subTest(value=value), self.assertRaises(ProviderContractError):
                normalize_token_usage({"prompt_tokens":4096,"prompt_cache_hit_tokens":value})

    def test_retry_classification(self):
        self.assertTrue(should_retry(429,1302))
        self.assertTrue(should_retry(429,1305))
        self.assertFalse(should_retry(429,1113))
        self.assertFalse(should_retry(429,"insufficient_balance"))
        self.assertFalse(should_retry(401))
        self.assertTrue(should_retry(503))

if __name__ == "__main__":
    unittest.main()
