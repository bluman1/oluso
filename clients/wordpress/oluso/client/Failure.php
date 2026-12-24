<?php

declare(strict_types=1);

namespace Oluso;

/** A failed call to the sidecar. Its message never holds request contents. */
final class Failure extends \RuntimeException
{
}
