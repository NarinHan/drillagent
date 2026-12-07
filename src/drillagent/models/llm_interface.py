"""
Enhanced LLM Interface for DrillAgent

Key features:
1. Automatic agent loop - no manual conversation management needed
2. Conversation manager - automatic handling of message history
3. Provider abstraction - no provider-specific code in application layer
4. Usage tracking - monitor token usage and costs
5. Better error handling and type safety

Usage patterns:
1. Simple text generation:
   llm = LLMInterface(provider="claude", model_name="claude-sonnet-4-5-20250929")
   response = llm.generate(prompt="What is Python?")

2. Manual tool calling (backward compatible):
   text, tool_calls, assistant_msg = llm.generate_with_tools(
       prompt="Analyze this code",
       tools=tools,
       conversation_history=history
   )

3. Automatic agent loop (NEW - recommended):
   result = llm.run_agent_loop(
       task="Find all Python files and read the main.py",
       tools=tools,
       max_iterations=10
   )
   print(result['final_response'])
"""

import os
import json
import logging
import time
from typing import Optional, List, Dict, Any, Tuple, Callable
from pathlib import Path
from dataclasses import dataclass, field

# Import LLM logging utilities
from drillagent.utils.logging import (
    log_llm_interaction,
    log_agent_loop_start,
    log_agent_loop_end,
    log_tool_results
)


# ==================== Custom Exceptions ====================

class LLMError(Exception):
    """Base exception for LLM-related errors"""
    pass


class RateLimitError(LLMError):
    """Rate limit exceeded - can be retried after waiting"""
    pass


class TimeoutError(LLMError):
    """Request timed out - can be retried"""
    pass


class ToolExecutionError(LLMError):
    """Tool execution failed - non-fatal, can continue with error message"""
    pass


class InvalidResponseError(LLMError):
    """LLM returned invalid response - may be retried"""
    pass


class BudgetExceededError(LLMError):
    """Budget limit reached - analysis should be terminated"""
    pass


@dataclass
class UsageStats: # For run_agent_loop local usage
    """Track LLM API usage statistics"""
    total_tokens: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    api_calls:  int = 0
    tool_calls: int = 0 # TODO

    def update(self, usage_data: Optional[Dict] = None):
        """Update stats from API response usage data"""
        if not usage_data:
            return

        self.api_calls += 1
        self.total_tokens += usage_data.get('total_tokens', 0)
        # Here we handle both OpenAI and Claude naming conventions
        self.prompt_tokens += usage_data.get('input_tokens', 0) or usage_data.get('prompt_tokens', 0)
        self.completion_tokens += usage_data.get('output_tokens', 0) or usage_data.get('completion_tokens', 0)
        self.cached_tokens += usage_data.get('cached_tokens', 0) or 0

    def to_dict(self) -> Dict[str, int]:
        return {
            'total_tokens': self.total_tokens,
            'prompt_tokens': self.prompt_tokens,
            'completion_tokens': self.completion_tokens,
            'cached_tokens': self.cached_tokens,
            'api_calls': self.api_calls
        }


class ConversationManager:
    """
    Manages conversation history with automatic provider-specific formatting.

    This class encapsulates all provider differences so application code
    doesn't need to know about Claude vs OpenAI message formats.
    """

    def __init__(self, provider: str):
        """
        Args:
            provider: "claude" or "openai"
        """
        self.provider = provider.lower()
        self.messages: List[Dict[str, Any]] = []

    def add_user_message(self, content: str) -> None:
        """Add a user message to history"""
        self.messages.append({
            "role": "user",
            "content": content
        })

    def add_assistant_message(self, message: Dict[str, Any]) -> None:
        """
        Add assistant message in official API format.

        Args:
            message: Complete assistant message from generate_with_tools
                    (already in provider-specific format)
        """
        self.messages.append(message)

    def add_tool_results(
        self,
        tool_calls: List[Dict[str, Any]],
        tool_results: List[Any]
    ) -> None:
        """
        Add tool results to conversation history.
        Automatically handles provider differences internally.

        Args:
            tool_calls: List of tool calls from generate_with_tools
            tool_results: List of tool execution results (same order)
        """
        if self.provider == "claude":
            self._add_tool_results_claude(tool_calls, tool_results)
        elif self.provider == "openai":
            self._add_tool_results_openai(tool_calls, tool_results)

    def _add_tool_results_claude(
        self,
        tool_calls: List[Dict],
        tool_results: List[Any]
    ) -> None:
        """Claude: single user message with multiple tool_result blocks"""
        content_blocks = []

        for tool_call, result in zip(tool_calls, tool_results):
            result_str = str(result) if not isinstance(result, str) else result
            content_blocks.append({
                "type": "tool_result",
                "tool_use_id": tool_call["id"],
                "content": result_str
            })

        self.messages.append({
            "role": "user",
            "content": content_blocks
        })

    def _add_tool_results_openai(
        self,
        tool_calls: List[Dict],
        tool_results: List[Any]
    ) -> None:
        """OpenAI: separate tool message for each result"""
        for tool_call, result in zip(tool_calls, tool_results):
            result_str = str(result) if not isinstance(result, str) else result
            self.messages.append({
                "role": "tool",
                "tool_call_id": tool_call["id"],
                "name": tool_call["name"],
                "content": result_str
            })

    def get_messages(self) -> List[Dict[str, Any]]:
        """Get a copy of the conversation history"""
        return self.messages.copy()

    def clear(self) -> None:
        """Clear conversation history"""
        self.messages.clear()

    def __len__(self) -> int:
        """Return number of messages in history"""
        return len(self.messages)


class LLMInterface:
    """
    Enhanced LLM interface with automatic agent loop and conversation management.

    Features:
    - Supports Claude and OpenAI with unified interface
    - Automatic conversation history management
    - Built-in agent loop for tool calling
    - Usage statistics tracking
    - Provider differences fully encapsulated

    Example:
        # Create instance (supports multiple instances with different models)
        llm = LLMInterface(provider="claude", model_name="claude-sonnet-4-5-20250929")

        # Automatic agent loop (recommended)
        result = llm.run_agent_loop(
            task="Find and analyze main.py",
            tools=[ReadFileTool(), BashTool()],
            max_iterations=5
        )

        # Or manual control (backward compatible)
        text, tool_calls, msg = llm.generate_with_tools(
            prompt="Analyze this code",
            tools=tools
        )
    """

    def __init__(
        self,
        provider: str = "claude",
        model_name: Optional[str] = None,
        api_key: Optional[str] = None,
        api_key_file: Optional[str] = None,
        logger: Optional[logging.Logger] = None,
        output_dir: Optional[str] = None,
        budget_checker: Optional[Callable[[], bool]] = None,
        reasoning_effort: str = ""
    ):
        """
        Initialize LLM interface.

        Args:
            provider: "claude" or "openai"
            model_name: Model name (default: claude-sonnet-4-5-20250929 or gpt-4o)
            api_key: API key string (takes precedence)
            api_key_file: Path to file containing API key
            logger: Optional logger instance
            output_dir: Optional output directory for logging LLM interactions
            budget_checker: Optional callback that returns True if budget is exceeded
        """
        self.provider = provider.lower()
        self.logger = logger or logging.getLogger(__name__)
        self.output_dir = output_dir  # For LLM interaction logging
        self.budget_checker = budget_checker  # Callback to check if budget exceeded

        # Set default model names
        if model_name is None:
            if self.provider == "claude":
                model_name = "claude-sonnet-4-5-20250929"
            elif self.provider == "openai":
                model_name = "gpt-4o"
            else:
                raise ValueError(f"Unsupported provider: {provider}")

        self.model_name = model_name
        self.reasoning_effort = reasoning_effort  # "", "minimal", "low", "medium", "high"

        # Get API key (priority: parameter > file > environment)
        if api_key is None:
            if api_key_file and Path(api_key_file).exists():
                with open(api_key_file, 'r') as f:
                    api_key = f.read().strip()
            else:
                if self.provider == "claude":
                    api_key = os.environ.get("ANTHROPIC_API_KEY")
                elif self.provider == "openai":
                    api_key = os.environ.get("OPENAI_API_KEY")

        if not api_key:
            raise ValueError(
                f"API key not found for {provider}. "
                f"Provide via api_key parameter, api_key_file, or environment variable."
            )

        self.api_key = api_key

        # Initialize client
        if self.provider == "claude":
            try:
                import anthropic
                self.client = anthropic.Anthropic(api_key=self.api_key)
            except ImportError:
                raise ImportError(
                    "anthropic package not found. Install it with: pip install anthropic"
                )
        elif self.provider == "openai":
            try:
                import openai
                self.client = openai.OpenAI(api_key=self.api_key)
            except ImportError:
                raise ImportError(
                    "openai package not found. Install it with: pip install openai"
                )

    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.7,
        max_tokens: Optional[int] = None
    ) -> str:
        """
        Simple text generation without tools.

        Args:
            prompt: User prompt
            system_prompt: Optional system prompt
            temperature: Sampling temperature (0.0 to 1.0)
            max_tokens: Maximum tokens to generate (None = provider default)

        Returns:
            Generated text
        """
        if self.provider == "claude":
            return self._generate_claude(prompt, system_prompt, temperature, max_tokens)
        elif self.provider == "openai":
            return self._generate_openai(prompt, system_prompt, temperature, max_tokens)

    def generate_with_tools(
        self,
        prompt: str,
        tools: List,
        system_prompt: Optional[str] = None,
        conversation_history: Optional[List[Dict]] = None,
        temperature: float = 0.7,
        max_tokens: Optional[int] = None
    ) -> Tuple[str, List[Dict[str, Any]], Dict[str, Any], str, Optional[Dict[str, int]]]:
        """
        Generate response with tool calling support (manual mode).

        This is the backward-compatible interface for manual conversation management.
        For automatic agent loop, use run_agent_loop() instead.

        Args:
            prompt: User prompt
            tools: List of AgentTool instances
            system_prompt: Optional system instruction
            conversation_history: Previous messages for multi-turn conversation
            temperature: Sampling temperature
            max_tokens: Max tokens to generate (None = provider default)

        Returns:
            Tuple of (text_response, tool_calls, assistant_message, stop_reason, usage_stats)
            - text_response: LLM's textual reasoning/response
            - tool_calls: List of tool calls [{"id": "...", "name": "...", "arguments": {...}}, ...]
            - assistant_message: Complete assistant message in official API format
            - stop_reason: Why the generation stopped (e.g., "end_turn", "max_tokens", "tool_use", "stop")
            - usage_stats: Token usage for this call (prompt_tokens, completion_tokens, total_tokens)
        """
        if self.provider == "claude":
            return self._generate_with_tools_claude(
                prompt, tools, system_prompt, conversation_history, temperature, max_tokens
            )
        elif self.provider == "openai":
            return self._generate_with_tools_openai(
                prompt, tools, system_prompt, conversation_history, temperature, max_tokens
            )

    def run_agent_loop(
        self,
        task: str,
        tools: List,
        system_prompt: Optional[str] = None,
        max_iterations: int = 10,
        temperature: float = 0.7,
        max_tokens: Optional[int] = None,
        tool_executor: Optional[Callable] = None,
        continuation_prompt: str = "Continue based on the tool results.",
        on_iteration: Optional[Callable[[int, str, List[Dict]], None]] = None,
        max_retries: int = 3
    ) -> Dict[str, Any]:
        """
        Automatic agent loop with tool calling - NO MANUAL CONVERSATION MANAGEMENT NEEDED.

        This method handles everything automatically:
        - Conversation history management
        - Tool execution
        - Provider-specific message formatting
        - Iteration control
        - Error handling with automatic retries
        - Finish tool detection for early exit

        The loop exits when:
        1. LLM calls the 'finish' tool (preferred - explicit completion signal)
        2. LLM stops calling tools with stop_reason 'end_turn'/'stop'
        3. Max iterations reached
        4. Error occurs

        Args:
            task: The task description for the agent
            tools: List of AgentTool instances (should include FinishTool for explicit completion)
            system_prompt: Optional system instruction
            max_iterations: Maximum number of iterations
            temperature: Sampling temperature
            max_tokens: Max tokens **per LLM generation** (None = provider default)
            tool_executor: Optional custom tool executor function(tool_calls, tools) -> List[results]
                          If None, uses default executor that calls tool.execute()
            continuation_prompt: Prompt to send after tool results (not used if finish tool is called)
            on_iteration: Optional callback(iteration, response, tool_calls) called each iteration
            max_retries: Maximum retries for rate limit/timeout errors (default: 3)

        Returns:
            Dict containing:
            - success: bool - whether task completed successfully
            - final_response: str - final text response from LLM (or finish tool message)
            - iterations: int - number of iterations used
            - conversation: ConversationManager - full conversation history
            - stop_reason: str - why the agent stopped: (This content is from LLM provider response)
                * 'finish_tool_true' - finish tool called with task_completed=true
                * 'finish_tool_false' - finish tool called with task_completed=false
                * 'finish_tool_partial' - finish tool called with task_completed=partial
                * 'end_turn'/'stop' - LLM stopped naturally without tool calls
                * 'max_iterations' - reached iteration limit
                * 'budget_exceeded' - budget limit reached before starting
                * 'rate_limit_error'/'timeout_error'/'llm_error' - various errors
            - task_completed: Optional[str] - 'true'/'false'/'partial' (only when finish tool used)
            - error: Optional[str] - error message if failed (This content is from our own handling)
            - usage_stats: Dict - token usage statistics for this agent loop only
        """
        # Check budget at the start of agent loop
        if self.budget_checker and self.budget_checker():
            self.logger.warning("Budget exceeded, skipping agent loop execution")
            return {
                'success': False,
                'final_response': '',
                'iterations': 0,
                'conversation': None,
                'stop_reason': 'budget_exceeded',
                'error': 'Budget exceeded before starting agent loop',
                'usage_stats': {'input_tokens': 0, 'output_tokens': 0, 'total_tokens': 0, 'api_calls': 0}
            }

        # Create local usage stats to track this agent loop's token consumption
        loop_usage_stats = UsageStats()

        # Log agent loop start if output_dir is configured
        if self.output_dir:
            try:
                log_agent_loop_start(
                    output_dir=self.output_dir,
                    task=task,
                    system_prompt=system_prompt,
                    provider=self.provider,
                    model_name=self.model_name
                )
            except Exception as e:
                self.logger.warning(f"Failed to log agent loop start: {e}")

        try:
            # Create conversation manager to handle history automatically
            conversation = ConversationManager(self.provider)

            text_response = ""
            stop_reason = "unknown"

            # Prepare initial prompt based on whether this is the last iteration
            if max_iterations == 1:
                # Only one iteration allowed - can only use write_file, execute_bash, finish
                current_prompt = (
                    "CRITICAL: You have ONLY ONE iteration to complete this task. Make sure you will give a complete answer.\n"
                    "If you are asked to generate a testcase or PoV file. You are allowed to use the following tools: write_file, execute_bash.\n"
                    "1. Use write_file to generate the target PoV/testcase file (or a Python script that generates it)\n"
                    "2. If you wrote a Python script, use execute_bash to run it (e.g., 'python3 /path/to/script.py')\n"
                    "The task is as below.\n\n"
                    f"{task}"
                )
            else:
                current_prompt = task

            # Define tools allowed in the final iteration (for file generation and completion)
            final_iteration_allowed_tools = {'write_file', 'execute_bash', 'finish'}

            # 
            # This for loop has more than 300 lines...
            # 
            for iteration in range(1, max_iterations + 1): # 1 ~ max_iterations
                self.logger.info(f"run_agent_loop: {iteration}/{max_iterations}...")
                # Determine tools availability based on iteration
                # On the last iteration, only allow write_file, execute_bash, and finish tools
                if iteration == max_iterations:
                    current_tools = [t for t in tools if t.name() in final_iteration_allowed_tools]
                else:
                    current_tools = tools

                # Retry logic for rate limits and timeouts
                retry_count = 0
                while retry_count <= max_retries:
                    try:
                        # 
                        # Call LLM with tools
                        # 
                        text_response, tool_calls, assistant_message, stop_reason, call_usage = self.generate_with_tools(
                            prompt=current_prompt, # prepared before for-loop or at the end of for-loop
                            tools=current_tools,
                            system_prompt=system_prompt,
                            conversation_history=conversation.get_messages(),
                            temperature=temperature,
                            max_tokens=max_tokens
                        )

                        # Accumulate usage stats for this agent loop
                        if call_usage:
                            loop_usage_stats.update(call_usage)

                        # Success - break retry loop
                        break

                    except RateLimitError as e:
                        retry_count += 1
                        if retry_count > max_retries:
                            self.logger.error(f"Rate limit exceeded after {max_retries} retries")
                            result = {
                                'success': False,
                                'final_response': text_response,
                                'iterations': iteration,
                                'conversation': conversation,
                                'stop_reason': 'rate_limit_error',
                                'error': f"Rate limit exceeded: {e}",
                                'usage_stats': loop_usage_stats.to_dict()
                            }
                            # Log agent loop end
                            if self.output_dir:
                                try:
                                    log_agent_loop_end(
                                        output_dir=self.output_dir,
                                        success=False,
                                        final_response=text_response,
                                        iterations=iteration,
                                        stop_reason='rate_limit_error',
                                        error=f"Rate limit exceeded: {e}",
                                        usage_stats=loop_usage_stats.to_dict()
                                    )
                                except Exception as log_err:
                                    self.logger.warning(f"Failed to log agent loop end: {log_err}")
                            return result

                        # Exponential backoff
                        wait_time = min(2 ** retry_count, 60)  # Cap at 60 seconds
                        self.logger.warning(f"Rate limit hit, waiting {wait_time}s before retry {retry_count}/{max_retries}")
                        time.sleep(wait_time)
                        continue

                    except TimeoutError as e:
                        retry_count += 1
                        if retry_count > max_retries:
                            self.logger.error(f"Timeout after {max_retries} retries")
                            result = {
                                'success': False,
                                'final_response': text_response,
                                'iterations': iteration,
                                'conversation': conversation,
                                'stop_reason': 'timeout_error',
                                'error': f"Request timed out: {e}",
                                'usage_stats': loop_usage_stats.to_dict()
                            }
                            # Log agent loop end
                            if self.output_dir:
                                try:
                                    log_agent_loop_end(
                                        output_dir=self.output_dir,
                                        success=False,
                                        final_response=text_response,
                                        iterations=iteration,
                                        stop_reason='timeout_error',
                                        error=f"Request timed out: {e}",
                                        usage_stats=loop_usage_stats.to_dict()
                                    )
                                except Exception as log_err:
                                    self.logger.warning(f"Failed to log agent loop end: {log_err}")
                            return result

                        self.logger.warning(f"Request timed out, retrying {retry_count}/{max_retries}")
                        time.sleep(2 ** retry_count)  # Exponential backoff
                        continue

                    except LLMError as e:
                        # Fatal LLM error - don't retry
                        self.logger.error(f"LLM error at iteration {iteration}: {e}")
                        result = {
                            'success': False,
                            'final_response': text_response,
                            'iterations': iteration,
                            'conversation': conversation,
                            'stop_reason': 'llm_error',
                            'error': str(e),
                            'usage_stats': loop_usage_stats.to_dict()
                        }
                        # Log agent loop end
                        if self.output_dir:
                            try:
                                log_agent_loop_end(
                                    output_dir=self.output_dir,
                                    success=False,
                                    final_response=text_response,
                                    iterations=iteration,
                                    stop_reason='llm_error',
                                    error=str(e),
                                    usage_stats=loop_usage_stats.to_dict()
                                )
                            except Exception as log_err:
                                self.logger.warning(f"Failed to log agent loop end: {log_err}")
                        return result

                    except Exception as e:
                        # Unexpected error - don't retry
                        self.logger.error(f"Unexpected error at iteration {iteration}: {e}", exc_info=True)
                        result = {
                            'success': False,
                            'final_response': text_response,
                            'iterations': iteration,
                            'conversation': conversation,
                            'stop_reason': 'unexpected_error',
                            'error': str(e),
                            'usage_stats': loop_usage_stats.to_dict()
                        }
                        # Log agent loop end
                        if self.output_dir:
                            try:
                                log_agent_loop_end(
                                    output_dir=self.output_dir,
                                    success=False,
                                    final_response=text_response,
                                    iterations=iteration,
                                    stop_reason='unexpected_error',
                                    error=str(e),
                                    usage_stats=loop_usage_stats.to_dict()
                                )
                            except Exception as log_err:
                                self.logger.warning(f"Failed to log agent loop end: {log_err}")
                        return result

                # Automatically add messages to history
                conversation.add_user_message(current_prompt)
                conversation.add_assistant_message(assistant_message)

                # Optional callback
                if on_iteration:
                    on_iteration(iteration, text_response, tool_calls)

                # Check stop_reason for proper completion
                if stop_reason in ["max_tokens", "length"]:
                    self.logger.warning(f"Response truncated at iteration {iteration} (stop_reason: {stop_reason})")
                    # Continue to next iteration with warning, might still succeed

                # If no tool calls, check if task is genuinely complete
                if not tool_calls or len(tool_calls) == 0:
                    if stop_reason in ["end_turn", "stop"]:
                        # Genuine completion
                        result = {
                            'success': True,
                            'final_response': text_response,
                            'iterations': iteration,
                            'conversation': conversation,
                            'stop_reason': stop_reason,
                            'usage_stats': loop_usage_stats.to_dict()
                        }
                        # Log agent loop end
                        if self.output_dir:
                            try:
                                log_agent_loop_end(
                                    output_dir=self.output_dir,
                                    success=True,
                                    final_response=text_response,
                                    iterations=iteration,
                                    stop_reason=stop_reason,
                                    usage_stats=loop_usage_stats.to_dict()
                                )
                            except Exception as log_err:
                                self.logger.warning(f"Failed to log agent loop end: {log_err}")
                        return result
                    elif stop_reason in ["max_tokens", "length"]:
                        # Response was truncated but no tool calls
                        self.logger.warning(f"Response truncated without tool calls - treating as incomplete")
                        result = {
                            'success': False,
                            'final_response': text_response,
                            'iterations': iteration,
                            'conversation': conversation,
                            'stop_reason': stop_reason,
                            'error': "Response truncated (token limit reached)", # due to output limit or context window limit
                            'usage_stats': loop_usage_stats.to_dict()
                        }
                        # Log agent loop end
                        if self.output_dir:
                            try:
                                log_agent_loop_end(
                                    output_dir=self.output_dir,
                                    success=False,
                                    final_response=text_response,
                                    iterations=iteration,
                                    stop_reason=stop_reason,
                                    error="Response truncated (token limit reached)",
                                    usage_stats=loop_usage_stats.to_dict()
                                )
                            except Exception as log_err:
                                self.logger.warning(f"Failed to log agent loop end: {log_err}")
                        return result
                    else:
                        # Unknown stop reason, assume complete
                        result = {
                            'success': True,
                            'final_response': text_response,
                            'iterations': iteration,
                            'conversation': conversation,
                            'stop_reason': stop_reason,
                            'usage_stats': loop_usage_stats.to_dict()
                        }
                        # Log agent loop end
                        if self.output_dir:
                            try:
                                log_agent_loop_end(
                                    output_dir=self.output_dir,
                                    success=True,
                                    final_response=text_response,
                                    iterations=iteration,
                                    stop_reason=stop_reason,
                                    usage_stats=loop_usage_stats.to_dict()
                                )
                            except Exception as log_err:
                                self.logger.warning(f"Failed to log agent loop end: {log_err}")
                        return result

                # Execute tools with error handling
                try:
                    if tool_executor:
                        tool_results = tool_executor(tool_calls, tools)
                    else:
                        tool_results = self._default_tool_executor(tool_calls, tools)
                except ToolExecutionError as e:
                    # Tool execution failed but not fatal - let LLM see the error
                    self.logger.warning(f"Tool execution failed: {e}")
                    tool_results = [f"Error: {e}"] * len(tool_calls)
                except Exception as e:
                    # Unexpected tool error - also not fatal
                    self.logger.error(f"Unexpected tool error: {e}", exc_info=True)
                    tool_results = [f"Unexpected error: {e}"] * len(tool_calls)

                # Log tool results to update the last interaction
                # Pass both tool_calls and tool_results for structured logging
                if self.output_dir:
                    try:
                        log_tool_results(self.output_dir, tool_calls, tool_results)
                    except Exception as e:
                        self.logger.warning(f"Failed to log tool results: {e}")

                # Automatically add tool results to history (handles provider differences)
                conversation.add_tool_results(tool_calls, tool_results)

                # ==================== Finish Tool Detection ====================
                # Check if the LLM called the 'finish' tool to signal task completion
                # This allows early exit from the loop without wasting continuation prompts
                for i, tool_call in enumerate(tool_calls):
                    if tool_call.get('name') == 'finish':
                        # Extract finish tool result
                        finish_result = tool_results[i]

                        # Handle both dict results and error strings
                        if isinstance(finish_result, dict):
                            task_completed = finish_result.get('task_completed', 'false')
                            # IMPORTANT: Prefer text_response over finish tool's message
                            # The text_response contains the LLM's actual analysis output (may include JSON),
                            # while finish tool's message is just a brief summary signal.
                            # Only fall back to finish tool's message if text_response is empty.
                            finish_message = text_response if text_response.strip() else finish_result.get('message', '')
                            finish_success = finish_result.get('success', True)
                        else:
                            # Error occurred during finish tool execution
                            task_completed = 'false'
                            finish_message = str(finish_result)
                            finish_success = False

                        # Determine overall success based on task_completed status
                        # 'true' or 'partial' are considered successful exits
                        success = finish_success and task_completed in ['true', 'partial']

                        self.logger.info(
                            f"Finish tool called at iteration {iteration}: "
                            f"task_completed={task_completed}, success={success}"
                        )

                        result = {
                            'success': success,
                            'final_response': finish_message,
                            'iterations': iteration,
                            'conversation': conversation,
                            'stop_reason': f'finish_tool_{task_completed}',
                            'task_completed': task_completed,
                            'usage_stats': loop_usage_stats.to_dict()
                        }

                        # Add error info if task was not completed
                        if task_completed == 'false':
                            result['error'] = f"Task not completed: {finish_message}"

                        # Log agent loop end
                        if self.output_dir:
                            try:
                                log_agent_loop_end(
                                    output_dir=self.output_dir,
                                    success=success,
                                    final_response=finish_message,
                                    iterations=iteration,
                                    stop_reason=f'finish_tool_{task_completed}',
                                    usage_stats=loop_usage_stats.to_dict()
                                )
                            except Exception as log_err:
                                self.logger.warning(f"Failed to log agent loop end: {log_err}")

                        return result
                # ==================== End Finish Tool Detection ====================

                # Prepare next iteration prompt based on remaining iterations
                next_iteration = iteration + 1
                if next_iteration == max_iterations:
                    # Next iteration is the last one: only write_file, execute_bash, finish tools available
                    current_prompt = (
                        "CRITICAL: This is your FINAL iteration. Make sure you give a complete answer now.\n\n"
                        "By default, you should NOT call any tools - just provide your final answer directly.\n\n"
                        "**Exception**: If your task requires generating a testcase or PoV file, you may use:\n"
                        "- `write_file`: to create the target file (or a Python script that generates it)\n"
                        "- `execute_bash`: to run the script if needed (e.g., run 'python3 /path/to/script.py' if you just created a python script)\n"
                        "- `finish`: to indicate task completion\n\n"
                        "**IMPORTANT**: If you write a Python script with `write_file`, you MUST also call `execute_bash` to run it in this final iteration!\n\n"
                        "**Warning**: This is your LAST response. You will NOT see any tool execution results!"
                    )
                elif next_iteration == max_iterations - 1:
                    # Next iteration is second-to-last: warn this is the last chance to use all tools
                    current_prompt = (
                        "IMPORTANT: This is your second-to-last iteration (maybe your LAST chance to call tools).\n"
                        "After this iteration, you will need to provide your final answer based on all available context.\n"
                        "Use tools wisely if needed, or get prepared to provide your final answer.\n"
                        "- If you are asked to generate a testcase or PoV file, conduct file generation operations now!\n"
                        "- In the next final iteration, you will only be able to use `write_file`, `execute_bash` and `finish`."
                        f"{continuation_prompt}"
                    )
                else:
                    # Normal continuation
                    current_prompt = continuation_prompt

            # Max iterations reached (without finish tool detected)
            result = {
                'success': False,
                'final_response': text_response,
                'iterations': max_iterations,
                'conversation': conversation,
                'stop_reason': 'max_iterations',
                'error': f"Max iterations ({max_iterations}) reached without completion",
                'usage_stats': loop_usage_stats.to_dict()
            }
            # Log agent loop end
            if self.output_dir:
                try:
                    log_agent_loop_end(
                        output_dir=self.output_dir,
                        success=False,
                        final_response=text_response,
                        iterations=max_iterations,
                        stop_reason='max_iterations',
                        error=f"Max iterations ({max_iterations}) reached without completion",
                        usage_stats=loop_usage_stats.to_dict()
                    )
                except Exception as log_err:
                    self.logger.warning(f"Failed to log agent loop end: {log_err}")
            return result

        finally:
            pass  # No cleanup needed - usage stats are local to this function

    def _default_tool_executor(
        self,
        tool_calls: List[Dict[str, Any]],
        tools: List
    ) -> List[Any]:
        """
        Default tool executor - calls tool.execute() for each tool call.

        Args:
            tool_calls: List of tool calls from LLM
            tools: List of available tool instances

        Returns:
            List of tool execution results
        """
        tool_registry = {tool.name(): tool for tool in tools}
        results = []

        for tool_call in tool_calls:
            tool_name = tool_call.get('name')
            tool_args = tool_call.get('arguments', {})

            if tool_name in tool_registry:
                try:
                    tool = tool_registry[tool_name]
                    result = tool.execute(**tool_args)
                    results.append(result)
                except Exception as e:
                    error_msg = f"Tool execution error: {str(e)}"
                    self.logger.error(f"{tool_name} failed: {error_msg}")
                    results.append(error_msg)
            else:
                error_msg = f"Unknown tool: {tool_name}"
                self.logger.error(error_msg)
                results.append(error_msg)

        return results

    # ==================== Private Implementation Methods ====================

    def _is_temperature_unsupported_model(self) -> bool:
        """
        Check if the current model doesn't support temperature parameter.

        Returns:
            True if the model doesn't support temperature, False otherwise
        """
        model_name_lower = self.model_name.lower()

        # Models containing these keywords don't support custom temperature
        unsupported_keywords = [
            "chat-latest",  # e.g., gpt-4.1-chat-latest only supports temperature=1
            "gpt-5",        # whole GPT-5 family (gpt-5, -mini, -nano, dated snapshots) only supports temperature=1
        ]
        for keyword in unsupported_keywords:
            if keyword in model_name_lower:
                return True

        # Specific models that don't support temperature
        unsupported_models = [
            "gpt-5-mini",
            "gpt-5-mini-2025-08-07",
            "gpt-5-2025-08-07",
            "gpt-6-luna",
            "o3-2025-04-16",
            "o4-mini-2025-04-16",
            # Add more models here as needed
        ]
        for unsupported_model in unsupported_models:
            if unsupported_model.lower() in model_name_lower:
                return True

        return False

    def _generate_claude(
        self,
        prompt: str,
        system_prompt: Optional[str],
        temperature: float,
        max_tokens: Optional[int]
    ) -> str:
        """Generate using Claude API (simple text generation) with streaming"""
        messages = [{"role": "user", "content": prompt}]

        # Claude API requires max_tokens, use default if not specified
        # Use 64000 (64k) as default to allow maximum output length
        effective_max_tokens = max_tokens if max_tokens is not None else 63999

        kwargs = {
            "model": self.model_name,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": effective_max_tokens,
        }

        if system_prompt:
            kwargs["system"] = system_prompt

        # Use streaming to avoid 10-minute timeout limit for long requests
        with self.client.messages.stream(**kwargs) as stream:
            # Wait for the complete response
            response = stream.get_final_message()

        # Capture this call's usage stats
        current_call_usage = None
        if hasattr(response, 'usage'):
            current_call_usage = {
                'input_tokens': response.usage.input_tokens,
                'output_tokens': response.usage.output_tokens,
                'total_tokens': response.usage.input_tokens + response.usage.output_tokens
            }
            # LHY: Output response.usage for debugging
            self.logger.debug(f"From Claude response: " + json.dumps(current_call_usage))

        # Get response text and stop reason
        text_response = response.content[0].text
        stop_reason = response.stop_reason if hasattr(response, 'stop_reason') else "unknown"

        # Log the interaction if output_dir is configured
        if self.output_dir:
            try:
                log_llm_interaction(
                    output_dir=self.output_dir,
                    interaction_data={
                        "provider": self.provider,
                        "model_name": self.model_name,
                        "system_prompt": system_prompt,
                        "user_prompt": prompt,
                        "assistant_response": text_response,
                        "tool_calls": [],  # No tool calls for simple generation
                        "stop_reason": stop_reason,
                        "usage_stats": current_call_usage
                    }
                )
            except Exception as e:
                self.logger.warning(f"Failed to log LLM interaction: {e}")

        return text_response

    def _generate_openai(
        self,
        prompt: str,
        system_prompt: Optional[str],
        temperature: float,
        max_tokens: Optional[int]
    ) -> str:
        """Generate using OpenAI API (simple text generation)"""
        messages = []

        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})

        messages.append({"role": "user", "content": prompt})

        # Build kwargs for API call
        kwargs = {
            "model": self.model_name,
            "messages": messages,
        }

        # Only add max_completion_tokens if specified
        if max_tokens is not None:
            kwargs["max_completion_tokens"] = max_tokens

        # Only add temperature if the model supports it
        # gpt-5-mini and similar models don't support temperature
        if not self._is_temperature_unsupported_model():
            kwargs["temperature"] = temperature

        # Reasoning effort (reasoning-capable models only)
        if self.reasoning_effort and self._is_temperature_unsupported_model():
            kwargs["reasoning_effort"] = self.reasoning_effort

        response = self.client.chat.completions.create(**kwargs)

        # Capture this call's usage stats
        current_call_usage = None
        if hasattr(response, 'usage') and response.usage:
            _ptd = getattr(response.usage, 'prompt_tokens_details', None)
            current_call_usage = {
                'prompt_tokens': response.usage.prompt_tokens,
                'completion_tokens': response.usage.completion_tokens,
                'cached_tokens': (getattr(_ptd, 'cached_tokens', 0) if _ptd else 0) or 0,
                'total_tokens': response.usage.total_tokens
            }
            # LHY: Output response.usage for debugging
            self.logger.debug(f"From OpenAI response: " + json.dumps(current_call_usage))

        # Get response text and stop reason
        text_response = response.choices[0].message.content
        stop_reason = response.choices[0].finish_reason if response.choices else "unknown"

        # Log the interaction if output_dir is configured
        if self.output_dir:
            try:
                log_llm_interaction(
                    output_dir=self.output_dir,
                    interaction_data={
                        "provider": self.provider,
                        "model_name": self.model_name,
                        "system_prompt": system_prompt,
                        "user_prompt": prompt,
                        "assistant_response": text_response,
                        "tool_calls": [],  # No tool calls for simple generation
                        "stop_reason": stop_reason,
                        "usage_stats": current_call_usage
                    }
                )
            except Exception as e:
                self.logger.warning(f"Failed to log LLM interaction: {e}")

        return text_response

    def _generate_with_tools_claude(
        self,
        prompt: str,
        tools: List,
        system_prompt: Optional[str],
        conversation_history: Optional[List[Dict]],
        temperature: float,
        max_tokens: Optional[int]
    ) -> Tuple[str, List[Dict], Dict, str, Optional[Dict[str, int]]]:
        """Claude-specific tool calling implementation with streaming"""

        # Convert tools to Claude's schema
        tool_schemas = [tool.to_claude_schema() for tool in tools]

        # Build messages
        messages = conversation_history.copy() if conversation_history else []
        messages.append({"role": "user", "content": prompt})

        # Claude API requires max_tokens, use default if not specified
        # Use 64000 (64k) as default to allow maximum output length
        effective_max_tokens = max_tokens if max_tokens is not None else 63999

        # Call Claude API with tools using streaming
        kwargs = {
            "model": self.model_name,
            "messages": messages,
            "tools": tool_schemas,
            "temperature": temperature,
            "max_tokens": effective_max_tokens
        }

        if system_prompt:
            kwargs["system"] = system_prompt

        try:
            # Use streaming to avoid 10-minute timeout limit for long requests
            with self.client.messages.stream(**kwargs) as stream:
                # Wait for the complete response
                response = stream.get_final_message()
        except Exception as e:
            # Convert API errors to our custom exceptions
            error_msg = str(e).lower()
            if 'rate' in error_msg or 'quota' in error_msg or '429' in error_msg:
                raise RateLimitError(f"Rate limit exceeded: {e}")
            elif 'timeout' in error_msg:
                raise TimeoutError(f"Request timed out: {e}")
            else:
                raise LLMError(f"Claude API error: {e}")

        # Capture this call's usage stats
        current_call_usage = None
        if hasattr(response, 'usage'):
            current_call_usage = {
                'input_tokens': response.usage.input_tokens,
                'output_tokens': response.usage.output_tokens,
                'total_tokens': response.usage.input_tokens + response.usage.output_tokens
            }
            # LHY: Output response.usage for debugging
            self.logger.debug(f"From Claude response: " + json.dumps(current_call_usage))

        # Get stop_reason from response
        stop_reason = response.stop_reason if hasattr(response, 'stop_reason') else "unknown"

        # Parse response
        text_response = ""
        tool_calls = []
        content_blocks = []

        for content_block in response.content:
            if content_block.type == "text":
                text_response += content_block.text
                content_blocks.append({
                    "type": "text",
                    "text": content_block.text
                })
            elif content_block.type == "tool_use":
                tool_calls.append({
                    "id": content_block.id,
                    "name": content_block.name,
                    "arguments": content_block.input
                })
                content_blocks.append({
                    "type": "tool_use",
                    "id": content_block.id,
                    "name": content_block.name,
                    "input": content_block.input
                })

        # LHY: Debug output for raw response content and tool calls
        tool_call_details = ""
        for tc in tool_calls:
            tool_call_details += f"  {tc['name']} with args {tc['arguments']}\n"
        self.logger.debug(f"LLM raw response content: {len(text_response)} chars. LLM tool calls: {len(tool_calls)}\n{tool_call_details}\n")

        # Build complete assistant message in Claude's official format
        assistant_message = {
            "role": "assistant",
            "content": content_blocks
        }

        # Log the interaction if output_dir is configured
        if self.output_dir:
            try:
                log_llm_interaction(
                    output_dir=self.output_dir,
                    interaction_data={
                        "provider": self.provider,
                        "model_name": self.model_name,
                        "system_prompt": system_prompt,
                        "user_prompt": prompt,
                        "assistant_response": text_response,
                        "tool_calls": tool_calls,
                        "stop_reason": stop_reason,
                        "usage_stats": current_call_usage
                    }
                )
            except Exception as e:
                self.logger.warning(f"Failed to log LLM interaction: {e}")

        return text_response, tool_calls, assistant_message, stop_reason, current_call_usage

    def _generate_with_tools_openai(
        self,
        prompt: str,
        tools: List,
        system_prompt: Optional[str],
        conversation_history: Optional[List[Dict]],
        temperature: float,
        max_tokens: Optional[int]
    ) -> Tuple[str, List[Dict], Dict, str, Optional[Dict[str, int]]]:
        """OpenAI-specific tool calling implementation"""

        # Convert tools to OpenAI's schema
        tool_schemas = [tool.to_openai_schema() for tool in tools]

        # Build messages
        # Containing: system prompt, conversation history, user prompt.
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})

        if conversation_history:
            messages.extend(conversation_history)

        messages.append({"role": "user", "content": prompt})

        # Build kwargs for API call
        kwargs = {
            "model": self.model_name,
            "messages": messages,
            "tools": tool_schemas,
            "tool_choice": "auto",
        }

        # Only add max_completion_tokens if specified
        if max_tokens is not None:
            kwargs["max_completion_tokens"] = max_tokens

        # Only add temperature if the model supports it
        # gpt-5-mini and similar models don't support temperature
        if not self._is_temperature_unsupported_model():
            kwargs["temperature"] = temperature

        # gpt-6-luna (and similar) reject "function tools with reasoning_effort" on
        # /v1/chat/completions unless reasoning_effort == 'none'. Omitting it is NOT
        # enough (the model applies a default effort), so force 'none' on the
        # tool-calling path. User-set effort still applies to no-tools generate().
        if "gpt-6" in self.model_name.lower():
            kwargs["reasoning_effort"] = "none"

        # Call OpenAI API with tools
        try:
            response = self.client.chat.completions.create(**kwargs)
        except Exception as e:
            # Convert API errors to our custom exceptions
            error_msg = str(e).lower()
            if 'rate' in error_msg or 'quota' in error_msg or '429' in error_msg:
                raise RateLimitError(f"Rate limit exceeded: {e}")
            elif 'timeout' in error_msg:
                raise TimeoutError(f"Request timed out: {e}")
            else:
                raise LLMError(f"OpenAI API error: {e}")

        # Capture this call's usage stats
        current_call_usage = None
        if hasattr(response, 'usage') and response.usage:
            _ptd = getattr(response.usage, 'prompt_tokens_details', None)
            current_call_usage = {
                'prompt_tokens': response.usage.prompt_tokens,
                'completion_tokens': response.usage.completion_tokens,
                'cached_tokens': (getattr(_ptd, 'cached_tokens', 0) if _ptd else 0) or 0,
                'total_tokens': response.usage.total_tokens
            }
            # LHY: Output response.usage for debugging
            self.logger.debug(f"From OpenAI response: " + json.dumps(current_call_usage))

        # Get stop_reason from response (OpenAI calls it finish_reason)
        stop_reason = response.choices[0].finish_reason if response.choices else "unknown"

        # Parse response
        message = response.choices[0].message
        text_response = message.content or ""

        tool_calls = []
        tool_calls_for_api = []
        if message.tool_calls:
            for tool_call in message.tool_calls:
                tool_calls.append({         # For our internal usage
                    "id": tool_call.id,
                    "name": tool_call.function.name,
                    "arguments": json.loads(tool_call.function.arguments)
                })
                tool_calls_for_api.append({ # For OpenAI API format
                    "id": tool_call.id,
                    "type": "function",
                    "function": {
                        "name": tool_call.function.name,
                        "arguments": tool_call.function.arguments
                    }
                })

        tool_call_details = ""
        for tc in tool_calls:
            tool_call_details += f"  {tc['name']} with args {tc['arguments']}\n"
        self.logger.debug(f"LLM raw response content: {len(text_response)} chars. LLM tool calls: {len(tool_calls)}\n{tool_call_details}\n") # LHY: Debug output

        # Build complete assistant message in OpenAI's official format
        assistant_message = {
            "role": "assistant",
            "content": text_response
        }
        if tool_calls_for_api:
            assistant_message["tool_calls"] = tool_calls_for_api

        # Log the interaction if output_dir is configured
        if self.output_dir:
            try:
                # Currently, we don't log conversation_history for simplicity. But such content is sent to LLMs during interaction.
                log_llm_interaction(
                    output_dir=self.output_dir,
                    interaction_data={
                        "provider": self.provider,
                        "model_name": self.model_name,
                        "system_prompt": system_prompt,
                        "user_prompt": prompt,
                        "assistant_response": text_response,
                        "tool_calls": tool_calls,
                        "stop_reason": stop_reason,
                        "usage_stats": current_call_usage
                    }
                )
            except Exception as e:
                self.logger.warning(f"Failed to log LLM interaction: {e}")

        return text_response, tool_calls, assistant_message, stop_reason, current_call_usage

    # ==================== Utility Static Methods ====================

    @staticmethod
    def extract_json_from_response(response: str) -> Optional[Dict[str, Any]]:
        """
        Extract JSON object from LLM response text.

        This method handles various formats that LLMs commonly use when returning JSON:
        1. JSON wrapped in markdown code blocks (```json ... ``` or ``` ... ```)
        2. Raw JSON object embedded in text (finds first { to last })
        3. Pure JSON response (entire response is valid JSON)

        Args:
            response: The LLM response text that may contain JSON

        Returns:
            Extracted JSON as a dictionary, or None if extraction fails

        Example:
            >>> response = '''Here is the result:
            ... ```json
            ... {"name": "test", "value": 123}
            ... ```
            ... '''
            >>> LLMInterface.extract_json_from_response(response)
            {'name': 'test', 'value': 123}
        """
        if not response or not isinstance(response, str):
            return None

        # Method 1: Try markdown code block first
        if '```' in response:
            parts = response.split('```')
            for i, part in enumerate(parts):
                # Check odd-indexed parts (content inside code blocks)
                if i > 0 and i % 2 == 1:
                    lines = part.strip().split('\n')
                    # Remove language identifier if present (e.g., "json")
                    if lines and lines[0].strip().lower() in ['json', '']:
                        json_str = '\n'.join(lines[1:]) if lines[0].strip() else part.strip()
                    else:
                        json_str = part.strip()
                    try:
                        data = json.loads(json_str)
                        if data:
                            return data
                    except json.JSONDecodeError:
                        continue

        # Method 2: Try finding JSON object in response (first { to last })
        if '{' in response and '}' in response:
            start_idx = response.find('{')
            end_idx = response.rfind('}')
            if start_idx != -1 and end_idx > start_idx:
                try:
                    return json.loads(response[start_idx:end_idx + 1])
                except json.JSONDecodeError:
                    pass

        # Method 3: Try parsing entire response as JSON
        try:
            return json.loads(response.strip())
        except json.JSONDecodeError:
            return None
