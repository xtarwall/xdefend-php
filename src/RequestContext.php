<?php

declare(strict_types=1);

namespace XDefend;

/** what the rules read about one request (rules.js requestContext) */
final class RequestContext
{
    public string $method = 'GET';
    public string $path = '/';
    public string $query = '';
    /** @var list<array{0:string,1:?string}> */
    public array $params = [];
    /** @var list<string> */
    public array $parts = [];
    public bool $malformed = false;
    /** @var array<string,mixed>|null */
    public ?array $headers = null;
    public string $body = '';
    /** @var mixed the parsed body (a \stdClass or array) when the request carried one */
    public $bodyObj = null;
    /** the body text was cut at maxBody (or not read whole): the stored-XSS rule never JSON-parses a cut body */
    public bool $truncated = false;
    /** the guard set this when the request path is a canonicalised xss-stored-refuse route (a content hit refuses there) */
    public bool $xssRefuseRoute = false;

    public function header(string $name): string
    {
        return Rules::headerOf($this->headers, $name);
    }
}
